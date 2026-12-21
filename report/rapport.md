# CipherChat : Rapport

## 1. Contexte et modèle de menace

## 1.1. Contexte

CipherChat est une messagerie chiffrée de bout en bout en version réduite, sur le principe de Signal. Les utilisateurs ne communiquent jamais directement : ils passent par un serveur, l'annuaire, qui publie les clefs publiques de chacun et relaie les messages chiffrés.

Ce serveur doit transporter les messages sans pouvoir les lire, et le sujet le suppose malveillant. Nous voulons aussi qu'un attaquant qui vole la clef de chaîne courante d'un utilisateur ne puisse pas déchiffrer les messages déjà échangés : c'est la confidentialité persistante.

Dans la suite du rapport, Alice écrit à Bob et Mallory contrôle l'annuaire.

## 1.2. Ce que l'on protège et contre qui

Nous cherchons à protéger :

- Le contenu des messages, qui doit rester confidentiel
- L'intégrité du contenu et de l'en-tête (expéditeur, destinataire, numéro de message)
- L'unicité des messages : un message déjà accepté ne doit pas l'être une seconde fois
- Les messages passés, si l'état courant d'un client est volé

Nous avons retenu trois attaquants, qui connaissent tous les algorithmes, les formats et le code du projet.

| Attaquant | Ce qu'il sait | Ce qu'il contrôle |
|:---|:---|:---|
| Observateur du réseau | Tout ce qui transite : clefs publiques, en-têtes, chiffrés, taille et heure des messages | Rien |
| Annuaire malveillant (Mallory) | La même chose, puisque tout passe par lui | Les clefs publiques qu'il renvoie et les messages qu'il relaie : il peut les modifier, les supprimer, les retarder, les rejouer ou en fabriquer |
| Voleur d'état | L'état d'un client à un instant donné, clef de chaîne courante comprise, et les chiffrés enregistrés auparavant | Rien, son accès est ponctuel et en lecture seule |

L'annuaire malveillant est l'attaquant principal : placé entre Alice et Bob par construction, il est en position d'homme du milieu.

Nous supposons que l'attaquant n'a pas accès aux clefs privées d'Alice et de Bob, sauf dans le scénario du vol d'état, et qu'il ne sait casser ni X25519, ni Ed25519, ni AES-GCM, ni SHA-256.

## 1.3. Ce que le modèle ne couvre pas

La signature de la prekey prouve que celle-ci vient du détenteur de la clef d'identité placée dans le même paquet. Elle ne prouve pas que cette clef d'identité est celle de Bob.

Si Mallory remplace la prekey seule, comme dans l'attaque du sujet, la signature ne correspond plus et Alice refuse la session. Si elle remplace le paquet entier par le sien, la signature est valide : Alice ne le détecte que si elle connaît déjà la clef d'identité de Bob par un autre canal. Le paramètre `expected_identity` de la fonction `initiate_session()` sert à cette comparaison.

D'autres points restent en dehors du modèle :

- L'en-tête circule en clair, donc l'annuaire sait qui écrit à qui, quand et combien de messages
- Bob ne vérifie pas qui lui écrit : le champ expéditeur de l'en-tête est une simple déclaration
- La prekey de Bob sert à toutes ses sessions et n'est jamais renouvelée. Si elle est volée, les clefs racines des sessions enregistrées peuvent être recalculées : la confidentialité persistante que nous démontrons porte uniquement sur la clef de chaîne

## 2. Conception

## 2.1. Architecture

Le système a trois acteurs : deux clients, Alice et Bob, et l'annuaire par lequel passent tous leurs échanges.

Le code cryptographique est regroupé dans le paquet `cipherchat/`, avec un module par étape du socle. Ce paquet ne fait aucune entrée-sortie : les tests, les mesures et la démonstration web du dossier `web/` appellent directement ce code.

Pour l'annuaire et le client, qui relèvent de la partie C, nous nous sommes mis d'accord sur un annuaire en mémoire, sans réseau, que le client reçoit en paramètre. Il suffira alors de lui passer un annuaire malveillant pour réaliser l'attaque, sans modifier son code.

Pour obtenir un client vulnérable, la fonction `initiate_session()` a une option `verify_prekey`. Lorsqu'elle vaut `False`, la signature de la prekey n'est plus vérifiée. Le code vulnérable et le code correct ne diffèrent que par cette vérification.

Le tableau suivant associe chaque menace au mécanisme qui y répond :

| Menace | Mécanisme | Module |
|:---|:---|:---|
| L'annuaire remplace la prekey de Bob | Signature Ed25519 de la prekey, vérifiée avant tout calcul de clef | `identity.py`, `session.py` |
| L'annuaire lit les messages qu'il relaie | Clef racine issue d'un X25519 éphémère et de HKDF, puis AES-256-GCM | `session.py`, `message.py` |
| Un message ou son en-tête est modifié | Tag AES-GCM, en-tête passé en données associées | `message.py` |
| Un message est rejoué | Refus d'un numéro de message déjà vu, et d'une clef éphémère déjà reçue pour le premier message | `message.py`, `session.py` |
| La clef de chaîne courante est volée | Ratchet : dérivation à sens unique, clef de chaîne remplacée à chaque message | `ratchet.py` |

## 2.2. Ouverture de session

Dans le schéma, `IK_B` est la clef d'identité publique de Bob, `SPK_B` sa prekey publique (`spk_B` en privé), `EK` la clef éphémère publique d'Alice (`ek` en privé) et `RK` la clef racine.

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Annuaire
    participant B as Bob

    B->>S: (1) publier IK_B, SPK_B, sig
    A->>S: (2) demander les clefs de Bob
    S-->>A: IK_B, SPK_B, sig
    Note over A: (3) vérifier sig avec IK_B<br/>(4) tirer (ek, EK)<br/>RK = HKDF(X25519(ek, SPK_B))
    A->>S: (5) EK, en-tête, chiffré
    S->>B: (6) EK, en-tête, chiffré
    Note over B: RK = HKDF(X25519(spk_B, EK))
```

Bob publie son paquet : sa clef d'identité Ed25519, sa prekey X25519 et la signature de la prekey par la clef d'identité (étape 1).

Alice récupère ce paquet et vérifie la signature avec `IK_B` (étapes 2 et 3). Si elle est invalide, l'exception `InvalidPrekeySignature` est levée et la session s'arrête avant tout calcul de clef.

Alice tire ensuite une paire éphémère et dérive la clef racine du secret X25519 par HKDF (étape 4). Elle ne conserve pas `ek` et envoie `EK` avec son premier message (étape 5).

Bob refuse une clef éphémère déjà acceptée (`ReplayedFirstMessage`), puis calcule la même clef racine avec `spk_B` et `EK` (étape 6).

L'attaque de la section 4 porte sur l'étape 3. Sans vérification, Alice calcule sa clef racine avec la prekey de Mallory, qui en détient la clef privée et voit passer `EK` : Mallory obtient la même clef racine qu'Alice, alors que Bob en dérive une autre. Le test `test_without_verification_mallory_gets_root_key()` vérifie ce scénario.

## 2.3. Formats et dérivation des clefs

Le paquet de clefs publié fait 128 octets. Ses trois champs ont une taille fixe et se suivent sans séparateur.

```mermaid
flowchart LR
    I["identité<br/>Ed25519<br/>32 octets<br/>(0 à 31)"] --- P["prekey<br/>X25519<br/>32 octets<br/>(32 à 63)"] --- S["signature<br/>Ed25519<br/>64 octets<br/>(64 à 127)"]
```

Le même paquet existe en JSON, avec les champs encodés en Base64. Un paquet dont un champ n'a pas la bonne taille est rejeté dès sa construction.

La signature porte sur l'étiquette `CipherChat v1 prekey` suivie des 32 octets de la prekey publique. Avec cette étiquette, une signature de prekey ne peut pas être présentée comme la signature d'un autre objet.

Le format des messages chiffrés (en-tête, nonce et texte chiffré en JSON) est détaillé dans la section 3.1.

La clef racine est dérivée du secret X25519 par HKDF-SHA256 :

```
secret = X25519(ek, SPK_B)        côté Alice
       = X25519(spk_B, EK)        côté Bob

RK = HKDF-SHA256(secret,
                 sel      = aucun,
                 info     = "CipherChat v1 root key" || IK_B || EK || SPK_B,
                 longueur = 32 octets)
```

Elle sert uniquement à initialiser le Ratchet : elle donne la première clef de chaîne `CK_0`, puis chaque clef de chaîne donne une clef de message `MK_i` et la clef de chaîne suivante.

```mermaid
flowchart LR
    RK --> CK_0 --> CK_1 --> CK_2 --> suite["..."]
    CK_0 --> MK_0
    CK_1 --> MK_1
    CK_2 --> MK_2
```

La dérivation est à sens unique : avec `CK_2`, on calcule les clefs des messages suivants, mais ni `CK_1`, ni `MK_0`, ni `MK_1`. Cette propriété suppose que le client efface aussi la clef racine une fois `CK_0` calculée.

## 2.4. Choix des primitives et des paramètres

Le tableau suivant résume les primitives utilisées :

| Usage | Primitive | Paramètres | Origine |
|:---|:---|:---|:---|
| Identité et signature de la prekey | Ed25519 | Clef publique de 32 octets, signature de 64 octets | Imposée par le sujet |
| Accord de clef | X25519 | Clefs de 32 octets, une paire éphémère par session | Imposée par le sujet |
| Clef racine | HKDF-SHA256 | Sortie de 32 octets, pas de sel, `info` formé d'une étiquette et des trois clefs publiques | HKDF imposé, paramètres choisis |
| Chiffrement des messages | AES-256-GCM | Clef de 32 octets, nonce aléatoire de 12 octets | Choisie parmi les deux proposées |
| Ratchet | HKDF-SHA256 puis HMAC-SHA256 | Une chaîne par sens de communication, une clef par message | Principe imposé, fonctions choisies |

Le sujet impose Ed25519 pour la clef d'identité et X25519 pour l'accord de clef. La clef d'identité ne fait que signer : l'accord de clef passe par une clef distincte, la prekey, de sorte qu'aucune clef ne sert à deux opérations différentes.

Alice tire une nouvelle paire éphémère à chaque session, donc deux sessions avec le même Bob ont deux clefs racines différentes. Comme elle ne garde pas la clef éphémère privée, voler ses clefs plus tard ne redonne pas la clef racine.

X25519 accepte n'importe quelle suite de 32 octets comme clef publique, et certaines valeurs donnent un secret nul quelle que soit la clef privée. La bibliothèque `cryptography` lève une erreur dans ce cas, que la fonction `dh()` transforme en `SessionError`. Le test `test_low_order_ephemeral_rejected()` le vérifie avec 32 octets nuls.

La sortie de X25519 n'a pas la distribution uniforme attendue d'une clef, d'où le passage par HKDF-SHA256. Nous n'utilisons pas de sel, car Alice et Bob ne partagent encore rien avant l'échange. Le champ `info` contient une étiquette et les trois clefs publiques (`IK_B`, `EK`, `SPK_B`) : Alice et Bob n'obtiennent la même clef racine que s'ils ont vu les mêmes clefs publiques.

Pour le chiffrement des messages, le sujet laissait le choix entre AES-GCM et ChaCha20-Poly1305. Les deux offrent un niveau de sécurité comparable dans notre cas. Nous avons retenu AES-256-GCM, qui est standardisé par le NIST et accéléré matériellement sur les processeurs actuels.

La clef fait 256 bits car le Ratchet produit des clefs de 32 octets, utilisables directement. Le nonce fait 12 octets, la taille recommandée pour GCM. Il est tiré au hasard, ce qui ne pose pas de problème ici : chaque clef de message vient du Ratchet et ne chiffre qu'un seul message, donc un même couple (clef, nonce) ne sert jamais deux fois.

Le Ratchet dérive la première clef de chaîne par HKDF-SHA256, puis avance par HMAC-SHA256. Son implémentation est décrite dans la section 3.2.




## 3. Implémentation et tests

## 3.1. Chiffrement et déchiffrement des messages

La première partie de l'implémentation consiste à mettre en place un système permettant de chiffrer et de déchiffrer les messages échangés entre les utilisateurs. 
Pour réaliser cela, nous avons utilisé l'algorithme AES-256-GCM.

Chaque message est chiffré à l'aide d'une clef de 32 octets et d'un nonce aléatoire de 12 octets.

Le chiffrement est réalisé à l'aide de la bibliothèque AESGCM :

```python

aesgcm = AESGCM(key)

ciphertext = aesgcm.encrypt(
    nonce,
    plaintext.encode("utf-8"),
    aad
)
```

L'en-tête du message contient trois informations : l'expéditeur, le destinataire et le numéro du message. Ces informations sont intégrées aux données authentifiées supplémentaires.

Cela permet de détecter toute modification de l'en-tête lors du déchiffrement.

Le résultat du chiffrement est ensuite organisé dans un dictionnaire contenant les informations nécessaires à la transmission du message. Le nonce et le texte chiffré sont encodés en Base64 afin de faciliter leur sérialisation au format JSON.

Lors du déchiffrement, le système vérifie la validité des données et l'authenticité du message. Si une modification est détectée ou si la clef est incorrecte, le déchiffrement est rejeté.

## 3.2. Implémentation du mécanisme de Ratchet

Afin d'éviter d'utiliser une même clef pour l'ensemble des messages, nous avons mis en place un mécanisme de Symmetric Ratchet.

Le principe consiste à dériver une nouvelle clef de message à chaque échange, tout en faisant évoluer une clef de chaîne.

Dans un premier temps, la clef de chaîne initiale est dérivée depuis une clef racine à l'aide de HKDF-SHA256. Un paramètre de contexte permet notamment de différencier les directions de communication.

Ensuite, la fonction `next_chain_step()` utilise deux opérations HMAC-SHA256 pour générer :

- Une clef de message (message_key)
- Une nouvelle clef de chaîne (next_chain_key)

```python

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
``` 

La classe SymmetricRatchet permet de gérer automatiquement cette évolution. À chaque appel, elle génère une nouvelle clef, remplace l'ancienne clef de chaîne et incrémente le numéro du message.

Enfin, une méthode `destroy()` permet de désactiver le mécanisme en supprimant la référence à la clef de chaîne actuelle.

## 3.3. Tests de fonctionnement

Afin de vérifier le bon fonctionnement des mécanismes développés, nous avons réalisé plusieurs tests automatisés à l'aide de la bibliothèque `pytest`.

Les tests du chiffrement et du Ratchet sont répartis en deux fichiers :

- `test_message.py` : vérification du chiffrement, du déchiffrement et de la protection contre les rejeux. Cette dernière que nous avons ajouté suite à la réalisation de l'attaque et du correctif.
- `test_ratchet.py` : vérification de la dérivation et du renouvellement des clefs.

Les tests des identités, de la session et de la démonstration web sont décrits dans les sections 3.6 et 3.7.

## 3.3.1. Tests du chiffrement et du déchiffrement

Les premiers tests permettent de vérifier le fonctionnement du chiffrement AES-256-GCM.

Nous vérifions notamment que :

- Un message correctement chiffré peut être déchiffré et restitue son contenu initial
- Une modification du texte chiffré est détectée
- Une modification de l'en-tête entraîne le rejet du message
- L'utilisation d'une mauvaise clef empêche le déchiffrement
- Un expéditeur ou un destinataire inattendu est refusé
- Une clef dont la taille est incorrecte est rejetée

Ces vérifications permettent de confirmer que le chiffrement assure bien la confidentialité et l'intégrité des messages.


## 3.3.2. Tests du mécanisme de Ratchet

Les tests du Ratchet permettent de vérifier le renouvellement des clefs et le bon fonctionnement de la dérivation cryptographique.

Plusieurs vérifications sont réalisées :

- La clef de chaîne initiale possède bien une taille de 32 octets
- Une même clef racine et un même contexte produisent une clef identique
- Deux directions de communication différentes produisent des clefs distinctes
- Chaque étape génère deux clefs distinctes
- La clef de chaîne évolue après chaque message
- Chaque message dispose d'une clef différente
- Les numéros des messages sont correctement incrémentés
- La clef de chaîne courante ne redonne aucune des clefs de message précédentes
- Un message chiffré avec une ancienne clef de message ne se déchiffre pas avec la clef de chaîne courante
- Un Ratchet désactivé par `destroy()` ne produit plus de clef
- Une clef initiale ou une clef racine invalide est rejetée

Ces tests permettent de vérifier que le mécanisme fait correctement évoluer les clefs au fil des échanges.

## 3.3.3. Tests de protection contre les rejeux

Nous avons également réalisé des tests spécifiques à la classe ReplayGuard.

Le premier consiste à recevoir un message une première fois, puis à tenter de le transmettre une seconde fois.

Le résultat attendu est que la première réception soit acceptée, tandis que la seconde déclenche une exception `ReplayError`.

Un second test permet de vérifier qu'un message invalide n'est pas enregistré comme reçu. Ainsi, un échec d'authentification ne vient pas modifier l'historique des messages acceptés.


## 3.4. Protection contre les attaques par rejeu

Afin d'éviter qu'un même message puisse être transmis plusieurs fois, nous avons développé une classe ReplayGuard.

Celle-ci utilise un dictionnaire permettant de mémoriser les numéros des messages déjà reçus, en fonction du couple expéditeur et destinataire.

Avant chaque déchiffrement, le système vérifie que le numéro du message n'a pas déjà été utilisé.

```python

def check(self, sender, recipient, message_number):

    conversation = (sender, recipient)

    if message_number in self._seen.get(conversation, set()):
        raise ReplayError(
            f"Message {message_number} déjà reçu."
        )
```

Si le message a déjà été reçu, une exception `ReplayError` est déclenchée.

Dans le cas contraire, le message est déchiffré puis enregistré uniquement si son authenticité a été vérifiée.

Cette organisation permet de limiter les attaques par rejeu.

L'historique des messages reçus est conservé uniquement en mémoire. Il est donc perdu lorsque le programme est arrêté.

## 3.5. Identités et ouverture de session

Les étapes 1 et 2 du socle sont implémentées dans `identity.py` et `session.py`.

La classe `Identity` regroupe les clefs privées d'un utilisateur : sa clef d'identité Ed25519 et sa prekey X25519. Seules les clefs publiques et la signature de la prekey sont publiées, dans un objet `PublicBundle`.

Côté Alice, la fonction `initiate_session()` vérifie la signature de la prekey, tire une clef éphémère et dérive la clef racine :

```python

if verify_prekey:
    verify_bundle(bundle)
ephemeral = X25519PrivateKey.generate()
ephemeral_public = ephemeral.public_key().public_bytes_raw()
shared_secret = dh(ephemeral, bundle.prekey)
root_key = derive_root_key(shared_secret, bundle.identity, ephemeral_public, bundle.prekey)
```

Côté Bob, la fonction `accept_session()` refait le calcul avec sa prekey privée et la clef éphémère reçue.

Comme la prekey n'est jamais renouvelée, un premier message rejoué redonnerait la même clef racine. Bob mémorise donc les clefs éphémères déjà acceptées et refuse celles qu'il a déjà vues.

## 3.6. Tests des identités et de la session

Les tests de ces deux modules sont répartis dans `test_identity.py` (9 tests) et `test_session.py` (7 tests).

Pour les identités, nous vérifions que :

- Les clefs et la signature ont la taille attendue
- La signature de la prekey est valide, et refusée pour une autre identité, une autre prekey ou une signature modifiée
- Le paquet publié se relit sans perte, en octets comme en JSON
- Un paquet de mauvaise taille est rejeté
- Le paquet publié ne contient aucune clef privée

Pour l'ouverture de session, nous vérifions que :

- Alice et Bob obtiennent la même clef racine
- Deux sessions avec le même destinataire donnent deux clefs racines différentes
- Une prekey remplacée par l'annuaire est refusée
- Sans vérification, Mallory obtient la clef racine d'Alice
- Une clef d'identité inattendue est refusée
- Un premier message rejoué est refusé
- Une clef éphémère nulle, qui est un point d'ordre faible, est refusée

## 3.7. Démonstration web

Nous avons ajouté une petite interface web dans `web/app.py`, écrite avec Flask. Elle tient dans une seule page et ne contient aucun calcul cryptographique : elle appelle uniquement les fonctions du paquet `cipherchat/`.

La page affiche trois colonnes, une par acteur. Alice et Bob peuvent chacun envoyer un message. Leur colonne montre les messages envoyés et reçus avec leur numéro, ainsi que le début de la clef de chaîne, qui change à chaque envoi. La colonne de l'annuaire ne montre que l'en-tête et le chiffré.

Deux cases à cocher servent à rejouer l'attaque :

- « Annuaire malveillant » : l'annuaire remplace la prekey de Bob par celle de Mallory
- « Client sans vérification de signature » : Alice appelle `initiate_session()` avec `verify_prekey=False`

Avec la première case seule, la session est refusée. Avec les deux, Mallory déchiffre chaque message, le lit puis le rechiffre pour le destinataire. Alice et Bob ne remarquent rien, et la colonne de l'annuaire affiche le texte en clair.

La démonstration se lance avec la commande suivante :

```
flask --app web.app run
```

Le fichier `test_web.py` contient 4 tests qui rejouent ces scénarios : la session normale, l'annuaire qui ne voit pas le clair, l'homme du milieu et sa détection.


## 4. Attaque

### 4.1. Principe de l'attaque

Nous considérons un annuaire contrôlé par Mallory. Bob publie normalement un paquet contenant sa clef d'identité Ed25519, sa prekey publique X25519 et la signature de cette prekey. Lorsque Alice demande le paquet de Bob, l'annuaire malveillant remplace uniquement la prekey publique de Bob par la prekey publique de Mallory. L'identité de Bob et la signature d'origine sont conservées.

La signature ne correspond alors plus à la prekey reçue. Un client qui vérifie cette signature détecte la substitution et refuse l'ouverture de session. En revanche, un client qui désactive cette vérification utilise la prekey de Mallory pour calculer sa clef racine.

### 4.2. Déroulement avec un client vulnérable

1. Bob publie son paquet de clefs dans l'annuaire.
2. Mallory remplace la prekey publique de Bob par sa propre prekey publique, sans modifier l'identité ni la signature de Bob.
3. Alice récupère le paquet falsifié et, faute de vérifier la signature, accepte la prekey de Mallory.
4. Alice génère une clef éphémère et calcule une clef racine à partir de la prekey substituée.
5. Mallory connaît la clef privée correspondant à cette prekey et observe la clef éphémère transmise. Elle peut donc recalculer la même clef racine qu'Alice.
6. Bob calcule de son côté une clef racine avec sa propre prekey privée. Cette clef est différente de celle d'Alice.

Mallory peut ainsi établir deux côtés de la communication et déchiffrer les messages qu'elle relaie avant de les rechiffrer pour le destinataire. Alice et Bob ne partagent pas directement la même clef de session.

### 4.3. Démonstration et tests

La classe `MaliciousDirectory`, dans `cipherchat/directory.py`, simule le remplacement de la prekey. Elle conserve l'identité et la signature publiées par Bob, de sorte que la vérification cryptographique échoue bien sur le paquet modifié.

La classe `Client`, dans `cipherchat/client.py`, récupère le paquet du destinataire auprès de l'annuaire et appelle `initiate_session()`. Le paramètre `verify_prekey` permet de comparer le comportement vulnérable (`False`) au comportement protégé (`True`).

Le fichier `attack/mitm.py` regroupe le scénario de démonstration. Les tests de `tests/test_attack.py` vérifient notamment que :

- un annuaire normal permet à deux clients d'obtenir la même clef racine ;
- la substitution de prekey est détectée par un client qui vérifie la signature ;
- un client qui ne vérifie pas la signature calcule une clef connue de Mallory ;
- la clef calculée par Bob est différente de celle d'Alice dans le scénario attaqué.

La démonstration porte sur le scénario précis de l'énoncé : l'annuaire remplace la prekey seule. Le remplacement de l'identité et de l'ensemble du paquet constitue un autre scénario, qui nécessite de comparer l'identité reçue à une identité de Bob connue à l'avance, par exemple avec `expected_identity`.

## 5. Correction

## 5.1. Anti-Rejeu

Afin de corriger la vulnérabilité liée aux attaques par rejeu, nous avons mis en place un mécanisme de protection à l'aide de la classe `ReplayGuard`.

Son fonctionnement repose sur la mémorisation des numéros des messages déjà reçus, en fonction du couple expéditeur et destinataire.

Avant chaque déchiffrement, le système vérifie que le numéro du message n'a pas déjà été utilisé. Si le message a déjà été reçu, une exception `ReplayError` est déclenchée et le message est rejeté.

L'enregistrement du message dans l'historique est uniquement effectué après un déchiffrement réussi et une vérification de son authenticité.

Cette correction permet donc d'empêcher qu'un même message soit accepté plusieurs fois par le destinataire.

Un test automatisé, `test_message_replay()`, permet de vérifier qu'une première réception est acceptée tandis qu'une seconde réception du même message est correctement rejetée.

Enfin, le test `test_replay_not_marked_after_invalid_message()` vérifie qu'un message invalide n'est pas enregistré dans l'historique des messages reçus.

## 5.2. Vérification de la signature de la prekey

La correction de l'attaque MITM consiste à vérifier la signature Ed25519 de la prekey avant de réaliser l'échange X25519. Le client appelle `verify_bundle()` au début de `initiate_session()`. Si la signature ne correspond pas à la prekey reçue et à la clef d'identité du paquet, une exception `InvalidPrekeySignature` est levée et aucune clef de session n'est dérivée.

Dans notre scénario, l'annuaire conserve la clef d'identité de Bob mais remplace sa prekey par celle de Mallory. La signature initiale ne peut donc pas authentifier la nouvelle prekey. Le client protégé refuse la session, empêchant Mallory d'obtenir une clef racine partagée avec Alice.

Le test `test_malicious_directory_substitution_is_detected()` vérifie le rejet de la prekey substituée. Le test `test_vulnerable_client_allows_mitm_but_protected_client_rejects_it()` compare les deux comportements : l'attaque réussit lorsque la vérification est désactivée et est bloquée lorsqu'elle est activée.

Cette vérification protège contre la substitution de la prekey seule. Pour se protéger également contre le remplacement du paquet complet par un paquet appartenant à Mallory, le client doit connaître et vérifier par un canal indépendant la clef d'identité attendue de Bob.


## 6. Mesures

Afin d'évaluer les performances de notre projet, nous avons développé un programme de benchmark permettant de mesurer le coût des différentes opérations cryptographiques.

Les mesures sont réalisées à l'aide du module `time` de Python, en utilisant `time.perf_counter()` afin d'obtenir une mesure précise des temps d'exécution.

Le programme est exécuté avec la commande suivante :

```bash
python -m bench.measures
```

Les résultats sont ensuite automatiquement exportés dans un fichier CSV (results.csv) et représentés graphiquement à l'aide de la bibliothèque matplotlib (results.png).

## 6.1. Conditions expérimentales

Afin d'obtenir des mesures comparables, nous avons défini les paramètres suivants :

- Nombre d'itérations : 1 000
- Taille du message initial : 1 024 octets
- Algorithme de chiffrement : AES-256-GCM
- Taille des clefs : 32 octets
- Fonction de dérivation : HKDF-SHA256
- Mécanisme de renouvellement : Symmetric Ratchet

À chaque itération, le programme effectue successivement plusieurs opérations :

- Dérivation d'une clef de chaîne initiale à partir d'une clef racine avec HKDF-SHA256
- Génération d'une nouvelle clef de message avec le Ratchet
- Chiffrement du message avec AES-256-GCM
- Déchiffrement du message afin de vérifier que son contenu initial est correctement restitué

Le programme vérifie également que le message déchiffré correspond bien au message initial à l'aide d'une assertion.

Une seconde expérience est consacrée à la protection contre les attaques par rejeu. Elle consiste à transmettre 1 000 fois le même message, d'abord sans protection, puis avec l'utilisation de la classe ReplayGuard.

Cette comparaison permet d'évaluer expérimentalement l'efficacité du mécanisme anti-rejeu.

## 6.2. Mesure des tailles

Nous avons commencé par mesurer la taille des différents éléments utilisés lors des échanges.

La taille de la clef est fixe et correspond à 32 octets, conformément au fonctionnement d'AES-256.

La taille de l'en-tête dépend des informations transmises, notamment de l'expéditeur, du destinataire et du numéro du message.

Enfin, la taille du message chiffré correspond à la taille de l'ensemble des données sérialisées au format JSON, comprenant l'en-tête, le nonce et le texte chiffré encodé en Base64.

Les résultats obtenus sont présentés ci-dessous :

| Élément | Taille moyenne |
|:---|---:|
| Clef AES-256 | 32 octets |
| Message initial | 1 024 octets |
| En-tête authentifié | 56,89 octets |
| Message sérialisé | 1 487,89 octets |

On constate que le message sérialisé occupe davantage d'espace que le message initial.

Cette augmentation s'explique principalement par l'encodage Base64 du texte chiffré et du nonce, ainsi que par l'ajout des informations nécessaires à la transmission du message.

Le volume transmis est donc supérieur d'environ 45 % à celui du message initial.

## 6.3. Mesure des temps d'exécution

Nous avons ensuite mesuré le temps nécessaire à l'exécution des principales opérations cryptographiques.

Pour chaque opération, le programme mesure séparément :

- Le temps de dérivation de la clef de chaîne initiale avec HKDF-SHA256
- Le temps d'avancement du Ratchet
- Le temps de chiffrement du message
- Le temps de déchiffrement du message

Les temps sont exprimés en millisecondes et correspondent à la moyenne des 1 000 exécutions.

Les résultats obtenus sont les suivants :

| Opération | Temps moyen |
|:---|---:|
| Dérivation HKDF-SHA256 | 0,00707 ms |
| Avancement du Ratchet | 0,00840 ms |
| Chiffrement AES-256-GCM | 0,01199 ms |
| Déchiffrement AES-256-GCM | 0,01192 ms |

On constate que la dérivation de la clef initiale est l'opération la plus rapide, avec un temps moyen de 0,00707 ms.

L'avancement du Ratchet nécessite quant à lui 0,00840 ms.

Le chiffrement et le déchiffrement présentent des performances très proches, respectivement de 0,01199 ms et 0,01192 ms.

Ces résultats montrent que les opérations de renouvellement et de dérivation des clefs représentent un coût relativement faible par rapport aux opérations de chiffrement et de déchiffrement.

## 6.4. Mesure de l'efficacité de la protection anti-rejeu

Afin d'évaluer l'efficacité de notre mécanisme de protection contre les attaques par rejeu, nous avons réalisé une expérience consistant à transmettre 1 000 fois un même message.

Nous avons effectué deux séries de mesures :

- Sans protection : le message est déchiffré sans utiliser la classe `ReplayGuard`
- Avec protection : le message est déchiffré en utilisant une instance de `ReplayGuard`, qui mémorise les numéros des messages déjà reçus

Les résultats obtenus sont présentés dans le tableau suivant :

| Configuration | Tentatives | Messages acceptés | Taux d'acceptation |
|---|---:|---:|---:|
| Sans protection | 1 000 | 1 000 | 100 % |
| Avec protection | 1 000 | 1 | 0,1 % |

Sans protection, les 1 000 tentatives sont acceptées. Le système autorise donc la réception répétée d'un même message.

Avec la protection `ReplayGuard`, seule la première réception est acceptée. Les 999 tentatives suivantes sont rejetées car le numéro du message a déjà été enregistré dans l'historique des messages reçus.

Le taux d'acceptation passe ainsi de 100 % à 0,1 %.

Il est important de préciser que cette dernière valeur comprend la première réception légitime. Si l'on considère uniquement les 999 tentatives suivantes, qui correspondent à de véritables rejeux, le taux de rejet atteint 100 %.

Cette expérience confirme donc l'efficacité de notre mécanisme anti-rejeu dans le scénario testé.

Le graphique `bench/replay_results.png`, généré avec matplotlib, permet de visualiser la différence entre les deux configurations.

## 6.5. Analyse des résultats

Les mesures réalisées permettent d'évaluer les performances des mécanismes cryptographiques de notre projet ainsi que l'efficacité de la protection contre les attaques par rejeu.

Concernant les performances, le chiffrement et le déchiffrement présentent des temps d'exécution très proches, respectivement de 0,01199 ms et 0,01192 ms.

Le mécanisme de Ratchet nécessite environ 0,00840 ms pour générer une nouvelle clef de message et faire évoluer la clef de chaîne. La dérivation initiale avec HKDF-SHA256 nécessite quant à elle environ 0,00707 ms.

Ces résultats montrent que les mécanismes de dérivation et de renouvellement des clefs ajoutent un coût limité aux opérations cryptographiques.

Concernant les tailles, le message initial de 1 024 octets atteint une taille moyenne de 1 487,89 octets après sérialisation. Cette augmentation est principalement liée à l'encodage Base64, au nonce, au tag d'authentification et aux informations supplémentaires nécessaires à la transmission du message.

Enfin, l'expérience consacrée à la protection anti-rejeu met en évidence une différence importante entre les deux configurations testées.

Sans protection, toutes les tentatives de réception du même message sont acceptées. Avec ReplayGuard, seule la première réception est autorisée et les 999 rejeux suivants sont rejetés.

Le taux de rejet des tentatives de rejeu atteint donc 100 % dans notre expérience.

## 6.6. Exportation des résultats

Trois fichiers sont générés dans le répertoire `bench/` lors des mesures :

- `results.csv` : contient les valeurs numériques obtenues lors des benchmarks, notamment les temps d'exécution, les tailles et les taux d'acceptation des rejeux
- `results.png` : représente graphiquement les temps moyens de dérivation, de chiffrement, de déchiffrement et d'avancement du Ratchet
- `replay_results.png` : représente graphiquement les taux d'acceptation des messages rejoués avec et sans protection

## 7. Limites et pistes

Malgré les mécanismes de sécurité développés, plusieurs limites restent présentes dans notre implémentation.

Dans un premier temps, notre implémentation du Ratchet reste volontairement simplifiée. Elle ne prend pas en charge la gestion des messages reçus dans le désordre ni la synchronisation entre plusieurs instances.

La protection contre les rejeux repose actuellement sur un historique conservé uniquement en mémoire. En cas d'arrêt du programme, cet historique est perdu. Une amélioration consisterait à conserver durablement les numéros des messages déjà reçus afin d'empêcher la réacceptation d'anciens messages après un redémarrage.

Les limites de l'ouverture de session sont décrites dans la section 1.3 : la signature ne prouve pas que la clef d'identité est bien celle de Bob, l'en-tête circule en clair et la prekey n'est jamais renouvelée.




## 8. Répartition du travail et références







Les différentes notions cryptographiques utilisées dans ce projet s'appuient sur les ressources suivantes :

- Documentation Python : https://docs.python.org/3/
- Documentation de la bibliothèque Cryptography : https://cryptography.io/
- Documentation Pytest : https://docs.pytest.org/
- Documentation NIST sur AES-GCM : https://csrc.nist.gov/pubs/sp/800/38/d/final
- Sujet du projet : Moad Dehbi, Cryptographie avancée, projets de groupe, projet 1 CipherChat (`CipherChat.pdf`)
- Cours de cryptographie avancée, séances 1 à 3, et TD
- RFC 7748, Elliptic Curves for Security (X25519) : https://www.rfc-editor.org/rfc/rfc7748
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA) : https://www.rfc-editor.org/rfc/rfc8032
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF) : https://www.rfc-editor.org/rfc/rfc5869
- Spécification X3DH de Signal : https://signal.org/docs/specifications/x3dh/
