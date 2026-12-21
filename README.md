# TLS-Audit

Auditeur passif de configuration TLS (versions 1.0–1.3, suites faibles, certificat X.509, HSTS), notation de A à F, export CSV/HTML et indicateur statistique IA de risque d'hameçonnage.
Projet étudiant (Ayari Nouha, Salem Hafedh).

## Installation

```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
```

Pour ré-entraîner le modèle IA (versions épinglées) :

```bash
pip install -r requirements-ml.txt
python scripts/entrainer_modele.py
```

## Utilisation (CLI)

```bash
python audit.py --domain example.com
python audit.py --input domaines.txt --output rapport --format both
```

Tests locaux avec les 5 serveurs de développement (`8441`–`8445`) :

```bash
# Terminal 1
python serveur_test.py

# Terminal 2 (mode dev requis pour --ca)
set TLS_AUDIT_MODE=dev
python audit.py --domain localhost --port 8441 --ca data/ca_test.pem
```

Lancer la suite de tests :

```bash
python -m pytest
```

## Module IA et sources de données

Le score IA (`score_phishing`) est un **indice statistique** [0, 1] basé sur 10 variables du certificat et du domaine enregistrable ([docs/IA.md](docs/IA.md)). Il ne modifie jamais la note TLS (A–F) et retourne `None` pour les domaines hébergés sur une plateforme partagée (Public Suffix List via `tldextract`).

Sources utilisées pour le jeu de données ([data/dataset_phishing.csv](data/dataset_phishing.csv)) :
- **Tranco** (`list_id=N4J7W`, 17/12/2026) — recherche académique, agrégeant Cisco Umbrella, Majestic (**CC BY 3.0**), CrUX (**CC BY-SA 4.0**) et Cloudflare Radar (**CC BY-NC 4.0** : **usage académique et non commercial**).
- **Phishing.Database** (`phishing-domains-ACTIVE.txt`) — licence **MIT**.
- **PhishTank** (`online-valid.csv`) — *Data* utilisables sans frais selon les conditions d'utilisation PhishTank, sans garantie d'exactitude.

## Limites connues et cadre éthique

- **Suites faibles et OpenSSL 3** : `RC4`, `3DES`, `DES` et `EXPORT` ne sont pas testables avec OpenSSL 3 moderne (résultat `None` / « non testable ici ») ; le test de versions TLS ne propose pas la suite `NULL`.
- **Signal IA modeste** : le certificat et le domaine enregistrable seuls constituent un signal faible (`PR-AUC = 0,6914`, précision très faible en prévalence réelle 1 % / 0,1 % ; voir [docs/IA.md](docs/IA.md)).
- **Cadre éthique** : tester uniquement des domaines dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation. Lecture passive uniquement (poignées de main TLS et lecture d'en-têtes).
