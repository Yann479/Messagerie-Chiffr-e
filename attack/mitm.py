"""Scénario pédagogique de substitution de prekey par un annuaire malveillant."""

from dataclasses import dataclass

from cipherchat.client import Client
from cipherchat.directory import MaliciousDirectory
from cipherchat.identity import Identity
from cipherchat.session import InvalidPrekeySignature, derive_root_key, dh


@dataclass(frozen=True)
class AttackResult:
    """Résultat de l'expérience MITM, sans exposer de clefs privées."""

    vulnerable_client_compromised: bool
    mallory_knows_alice_key: bool
    bob_has_same_key_as_alice: bool
    protected_client_rejected: bool


def demonstrate_mitm() -> AttackResult:
    """Compare le client vulnérable au client qui vérifie la signature.

    L'annuaire conserve l'identité et la signature de Bob, mais substitue sa
    prekey par celle de Mallory. La démonstration porte sur l'attaque demandée
    dans le sujet, et non sur le remplacement complet de l'identité.
    """
    directory = MaliciousDirectory()
    bob_identity = Identity.generate()
    mallory_identity = Identity.generate()
    bob = Client("bob", bob_identity, directory)
    bob.publish()
    directory.substitute_prekey("bob", mallory_identity.prekey_public)

    # Client vulnérable : Alice désactive explicitement la vérification.
    alice_vulnerable = Client("alice-vulnerable", Identity.generate(), directory)
    vulnerable_start = alice_vulnerable.start_session("bob", verify_prekey=False)

    # Mallory connaît sa propre prekey privée et voit passer la clef éphémère.
    mallory_secret = dh(mallory_identity.prekey, vulnerable_start.ephemeral_public)
    mallory_root = derive_root_key(
        mallory_secret,
        bob_identity.identity_public,
        vulnerable_start.ephemeral_public,
        mallory_identity.prekey_public,
    )
    bob_root = bob.accept_session(vulnerable_start.ephemeral_public)

    # Client protégé : la même substitution doit être rejetée.
    alice_protected = Client("alice-protected", Identity.generate(), directory)
    rejected = False
    try:
        alice_protected.start_session("bob", verify_prekey=True)
    except InvalidPrekeySignature:
        rejected = True

    return AttackResult(
        vulnerable_client_compromised=(mallory_root == vulnerable_start.root_key),
        mallory_knows_alice_key=(mallory_root == vulnerable_start.root_key),
        bob_has_same_key_as_alice=(bob_root == vulnerable_start.root_key),
        protected_client_rejected=rejected,
    )
