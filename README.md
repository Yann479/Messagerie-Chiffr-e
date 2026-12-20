# CipherChat

Messagerie chiffrée de bout en bout

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Utilisation

```bash
pytest <nom-fichier.py>                    
python -m bench.measures        # mesures pour le rapport
```

## Structure

- `cipherchat/` : coeur crypto (identités, session, messages, cliquet, annuaire, client)
- `attack/` : annuaire malveillant et démonstration de l'homme du milieu
- `web/` : GUI web de démo (Flask)
- `tests/` : tests `pytest`, un fichier par étape
- `bench/` : mesures (tailles, temps, taux de réussite)
- `notebooks/` : exécution de cellules
- `report/` : rapport et figures

## Répartition du Travail

| | Shahin | Yann | Liza |
|---|---|---|---|
| Fichiers Pricipaux | `identity.py`, `session.py` | `message.py`, `ratchet.py` | `directory.py`, `client.py` |
| Tests | `test_identity`, `test_session`  | `test_message` (rejeu, modification), `test_ratchet` (confidentialité persistante) | `test_attack` |
| Ensuite | GUI Flask (`web/`) | mesures (`bench/`) | attaque (`attack/`) |
| Rapport | contexte et modèle de menace, conception | implémentation et tests, mesures | attaque, correction |
