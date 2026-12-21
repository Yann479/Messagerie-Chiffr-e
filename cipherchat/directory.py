"""Annuaire de clefs publiques, avec une variante volontairement malveillante.

L'annuaire ne stocke que des PublicBundle : aucune clef privée ne lui est confiée.
"""

from dataclasses import replace

from cipherchat.identity import PublicBundle


class DirectoryError(Exception):
    """Erreur liée à la publication ou à la consultation de l'annuaire."""


class UnknownUser(DirectoryError):
    """L'utilisateur demandé n'est pas publié dans l'annuaire."""


class Directory:
    """Annuaire en mémoire associant un identifiant à un paquet public."""

    def __init__(self):
        self._bundles: dict[str, PublicBundle] = {}

    def publish(self, user_id: str, bundle: PublicBundle) -> None:
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("identifiant utilisateur invalide")
        if not isinstance(bundle, PublicBundle):
            raise TypeError("bundle doit être un PublicBundle")
        self._bundles[user_id] = bundle

    def get_bundle(self, user_id: str) -> PublicBundle:
        try:
            return self._bundles[user_id]
        except KeyError as exc:
            raise UnknownUser(f"Utilisateur inconnu : {user_id}") from exc


class MaliciousDirectory(Directory):
    """Annuaire de test qui remplace la prekey d'un utilisateur ciblé.

    L'identité et la signature originales sont conservées. La signature devient
    donc invalide pour la nouvelle prekey, ce qu'un client correct détecte.
    """

    def __init__(self):
        super().__init__()
        self._substitutions: dict[str, bytes] = {}

    def substitute_prekey(self, user_id: str, attacker_prekey: bytes) -> None:
        if user_id not in self._bundles:
            raise UnknownUser(f"Utilisateur inconnu : {user_id}")
        if not isinstance(attacker_prekey, bytes) or len(attacker_prekey) != 32:
            raise ValueError("la prekey X25519 doit faire 32 octets")
        self._substitutions[user_id] = attacker_prekey

    def get_bundle(self, user_id: str) -> PublicBundle:
        bundle = super().get_bundle(user_id)
        attacker_prekey = self._substitutions.get(user_id)
        if attacker_prekey is None:
            return bundle
        return replace(bundle, prekey=attacker_prekey)
