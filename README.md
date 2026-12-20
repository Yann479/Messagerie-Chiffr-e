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
