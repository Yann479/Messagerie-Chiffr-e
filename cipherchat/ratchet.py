""" Ratchet

- clef de chaîne initiale dérivée de la clef racine
- avancement : clef de chaîne -> (clef de message, nouvelle clef de chaîne)
- effacement de l'ancienne clef de chaîne et de la clef de message après usage

De cette manière, connaître une clef de chaîne ne permet pas de retrouver les clefs de message précédentes
"""

import hmac
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


KEY_SIZE = 32


class RatchetError(Exception):
    """Erreur liée au cliquet"""


def _validate_key(key):
    """Vérifie la taille d'une clef"""

    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("La clef doit faire exactement 32 octets")


def derive_initial_chain_key(root_key, direction="default"):
    """
    Dérive une clef de chaîne initiale depuis la clef racine

    Args:
        root_key: clef racine obtenue par HKDF lors de l'ouverture de session
        direction: contexte de dérivation

    Returns:
        Une clef de chaîne de 32 octets
    """

    _validate_key(root_key)

    if not isinstance(direction, str) or not direction:
        raise ValueError("Direction invalide")

    info = (
        "CipherChat symmetric ratchet v1 :"
        + direction
    ).encode("utf-8")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=None,
        info=info
    )

    return hkdf.derive(root_key)


def next_chain_step(chain_key):
    """
    Effectue une étape du cliquet

    A partir de la clef de chaîne actuelle, produit :
        - message_key : clef utilisée pour chiffrer un message
        - next_chain_key : clef utilisée à l'étape suivante

    Returns:
        (message_key, next_chain_key)
    """

    _validate_key(chain_key)

    message_key = hmac.new(
        chain_key,
        b"CipherChat message key v1",
        hashlib.sha256
    ).digest()

    next_chain_key = hmac.new(
        chain_key,
        b"CipherChat chain key v1",
        hashlib.sha256
    ).digest()

    return message_key, next_chain_key


class SymmetricRatchet:
    """
    Gestionnaire de cliquet symétrique

    Chaque appel à next_message_key() :
    - produit une nouvelle clef de message
    - avance la clef de chaîne
    - incrémente le numéro du message

    Une instance doit être utilisée pour une seule direction de communication
    """

    def __init__(self, initial_chain_key, initial_number=0):
        _validate_key(initial_chain_key)

        if (
            isinstance(initial_number, bool)
            or not isinstance(initial_number, int)
            or initial_number < 0
        ):
            raise ValueError("Numéro initial invalide")

        self._chain_key = initial_chain_key
        self._message_number = initial_number

    @property
    def message_number(self):
        """Numéro du prochain message"""

        return self._message_number

    def next_message_key(self):
        """
        Produit la clef du prochain message et avance le cliquet

        Returns:
            (message_number, message_key)
        """

        if self._chain_key is None:
            raise RatchetError("Le cliquet est désactivé")

        message_key, new_chain_key = next_chain_step(
            self._chain_key
        )

        number = self._message_number

        # Avancement du cliquet.
        self._chain_key = new_chain_key
        self._message_number += 1

        return number, message_key

    def get_current_chain_key(self):
        """
        Retourne une copie de la clef de chaîne actuelle

        Permet d'illsutrer les tests et démonstrations
        """

        if self._chain_key is None:
            raise RatchetError("Le cliquet est désactivé")

        return bytes(self._chain_key)

    def destroy(self):
        """
        Désactiver le cliquet et supprimer sa référence à la clef
        """

        self._chain_key = None
        self._message_number = 0
