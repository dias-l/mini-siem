# Mini-SIEM — Projet Python Cybersécurité

SIEM simplifié qui collecte les logs de trois sources (SSH/sudo, serveur web
Apache, pare-feu), les normalise en UTC, les stocke dans SQLite, détecte les
comportements suspects (force brute, scan de ports, attaques web, réputation
d'IP), corrèle les indices et présente des alertes exploitables via une API et
un tableau de bord Flask.

## Prérequis

- Python 3.10 ou plus récent

## Installation

Récupérer le projet, puis entrer dans son dossier, celui qui contient `main.py` :

```bash
git clone https://github.com/dias-l/mini-siem.git
cd mini-siem
```

Si le projet est déjà sur l'ordinateur, taper seulement `cd` suivi du chemin de
ce dossier.

Taper ensuite les commandes de son système.

Windows :

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Linux ou macOS :

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Utilisation

```bash
# 1. Collecte + normalisation + stockage
python main.py ingest

# 2. Détection + corrélation
python main.py detect

# 3. Export des alertes vers output/alertes.json
python main.py report

# Les trois étapes à la suite, en repartant d'une base vide
python main.py run

# Tableau de bord web (http://127.0.0.1:5000)
python main.py dashboard
```

- **Analyse** : taper seulement `python main.py run`, qui fait `ingest`, `detect`
  et `report` à la suite. Si on les lance plutôt une par une sur des logs déjà
  analysés, `ingest` affiche « 0 nouveaux événements ». C'est normal : ils sont
  déjà dans `siem.db`.
- **Site** : taper `python main.py dashboard` et ouvrir l'adresse dans un
  navigateur, puis faire Ctrl+C pour l'arrêter avant de continuer.

Les logs sont lus dans `data/logs/` et `data/threat_intel/`.
La configuration (seuils, fenêtres, signatures, liste blanche) se trouve dans
`config.yaml`.

### Analyser d'autres logs

Remplacer les fichiers de `data/logs/` en gardant leurs noms, puis lancer
`python main.py run` : la base `siem.db` est vidée avant l'analyse.

`ingest`, lancé seul, garde les événements déjà en base et n'ajoute que les
nouveaux. Pour repartir de zéro avec les commandes séparées, supprimer d'abord
`siem.db`.

`auth.log` ne donne ni l'année ni le fuseau horaire. Si les logs ne datent pas
de 2026 ou ne sont pas en UTC+2, adapter la section `parsing` de `config.yaml`.

## Tests

```bash
pytest   # 75 tests (analyseurs, stockage, règles, corrélation, site, commandes)
```

Le résultat doit finir par `75 passed`.

## Analyse de sensibilité des seuils

```bash
python scripts/analyse_seuils.py   # effet des seuils R1/R2/R4 (section 6 du rapport)
```

## Structure

| Dossier / fichier      | Rôle                                               |
|------------------------|----------------------------------------------------|
| `main.py`              | Point d'entrée CLI                                 |
| `config.yaml`          | Configuration (NF2)                                |
| `siem/parsers/`        | Analyseurs des trois sources                       |
| `siem/storage.py`      | Base SQLite (idempotente, requêtes paramétrées)    |
| `siem/detection/`      | Règles R1–R5 et corrélations C1–C2                 |
| `siem/export.py`       | Export JSON des alertes                            |
| `siem/dashboard/`      | Application web Flask                              |
| `scripts/`             | Utilitaires (analyse de sensibilité des seuils)    |
| `tests/`               | Tests pytest                                       |
