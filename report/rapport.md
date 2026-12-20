# CipherChat : Rapport

## 1. Contexte et modèle de menace

## 2. Conception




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

Les tests sont répartis en deux fichiers, correspondant aux deux principales parties du socle :

- `test_message.py` : vérification du chiffrement, du déchiffrement et de la protection contre les rejeux. Cette dernière que nous avons ajouté suite à la réalisation de l'attaque et du correctif.
- `test_ratchet.py` : vérification de la dérivation et du renouvellement des clefs.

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


## 4. Attaque

## 5. Correction

## 5.1 Anti-Rejeu

Afin de corriger la vulnérabilité liée aux attaques par rejeu, nous avons mis en place un mécanisme de protection à l'aide de la classe `ReplayGuard`.

Son fonctionnement repose sur la mémorisation des numéros des messages déjà reçus, en fonction du couple expéditeur et destinataire.

Avant chaque déchiffrement, le système vérifie que le numéro du message n'a pas déjà été utilisé. Si le message a déjà été reçu, une exception `ReplayError` est déclenchée et le message est rejeté.

L'enregistrement du message dans l'historique est uniquement effectué après un déchiffrement réussi et une vérification de son authenticité.

Cette correction permet donc d'empêcher qu'un même message soit accepté plusieurs fois par le destinataire.

Un test automatisé, `test_message_replay()`, permet de vérifier qu'une première réception est acceptée tandis qu'une seconde réception du même message est correctement rejetée.

Enfin, le test `test_replay_not_marked_after_invalid_message()` vérifie qu'un message invalide n'est pas enregistré dans l'historique des messages reçus.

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

Le volume transmis est donc supérieur d'environ 45% à celui du message initial.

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

Concernant les tailles, le message initial de 1 024 octets atteint une taille moyenne de 1 487,89 octets après sérialisation. Cette augmentation est principalement liée à l'encodage base 64, au nonce, au tag d'authentification et aux informations supplémentaires nécessaires à la transmission du message.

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




## 8. Répartition du travail et références







Les différentes notions cryptographiques utilisées dans ce projet s'appuient sur les ressources suivantes :

- Documentation Python : https://docs.python.org/3/
- Documentation de la bibliothèque Cryptography : https://cryptography.io/
- Documentation Pytest : https://docs.pytest.org/
- Documentation NIST sur AES-GCM : https://csrc.nist.gov/pubs/sp/800/38/d/final