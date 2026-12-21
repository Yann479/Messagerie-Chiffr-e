"""Client minimal de CipherChat utilisant un annuaire fourni en paramètre."""

from cipherchat.identity import Identity
from cipherchat.session import SessionStart, accept_session, initiate_session


class Client:
    """Représente un utilisateur et ses opérations d'ouverture de session."""

    def __init__(self, user_id: str, identity: Identity, directory):
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("identifiant utilisateur invalide")
        if not isinstance(identity, Identity):
            raise TypeError("identity doit être une Identity")
        if not hasattr(directory, "publish") or not hasattr(directory, "get_bundle"):
            raise TypeError("directory doit fournir publish() et get_bundle()")
        self.user_id = user_id
        self.identity = identity
        self.directory = directory

    def publish(self) -> None:
        """Publie uniquement le paquet public de l'utilisateur."""
        self.directory.publish(self.user_id, self.identity.public_bundle())

    def start_session(
        self,
        recipient: str,
        *,
        verify_prekey: bool = True,
        expected_identity: bytes | None = None,
    ) -> SessionStart:
        """Récupère la prekey du destinataire et démarre une session."""
        bundle = self.directory.get_bundle(recipient)
        return initiate_session(
            bundle,
            verify_prekey=verify_prekey,
            expected_identity=expected_identity,
        )

    def accept_session(self, ephemeral_public: bytes) -> bytes:
        """Accepte le premier message d'un correspondant."""
        return accept_session(self.identity, ephemeral_public)
