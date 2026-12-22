# TLS-Audit

Auditeur passif de configuration TLS (versions 1.0–1.3, suites faibles, certificat X.509, HSTS), notation de A à F, export CSV/HTML, API REST FastAPI sécurisée (anti-SSRF) et indicateur statistique IA.
Projet étudiant (Ayari Nouha, Salem Hafedh).

## Installation

Environnement recommandé : **Python 3.12** (utilisé dans l'image Docker).

```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux / macOS
pip install -r requirements-dev.txt
```

Pour ré-entraîner le modèle IA (versions épinglées) :

```bash
pip install -r requirements-ml.txt
python scripts/entrainer_modele.py
```

## Utilisation

### 1. Ligne de commande (CLI)
```bash
python audit.py --domain example.com
python audit.py --input domaines.txt --output rapport --format both
```

### 2. API REST (FastAPI)
Voir [docs/API.md](docs/API.md) et [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md) :

```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

### 3. Tests locaux (mode développement)
```bash
# Terminal 1 : 5 serveurs TLS locaux (8441=A, 8442=C, 8443-8445=F)
python serveur_test.py

# Terminal 2
set TLS_AUDIT_MODE=dev
python audit.py --domain localhost --port 8441 --ca data/ca_test.pem
```

Suite de tests complète :

```bash
python -m pytest
```

## Module IA et sources de données

Le champ `score_phishing` donne un **Indice de ressemblance avec des certificats de phishing** (**Indice à faible fiabilité, pas une preuve**) basé sur 10 variables du certificat et du domaine enregistrable ([docs/IA.md](docs/IA.md)). Il ne modifie jamais la note TLS (A–F) et retourne `None` pour les plateformes d'hébergement partagées (Public Suffix List via `tldextract`).

Sources utilisées pour [data/dataset_phishing.csv](data/dataset_phishing.csv) :
- **Tranco** (`list_id=N4J7W`, 17/12/2026) — recherche académique, agrégeant Cisco Umbrella, Majestic (**CC BY 3.0**), CrUX (**CC BY-SA 4.0**) et Cloudflare Radar (**CC BY-NC 4.0** : **usage académique et non commercial**).
- **Phishing.Database** (`phishing-domains-ACTIVE.txt`) — licence **MIT**.
- **PhishTank** (`online-valid.csv`) — *Data* utilisables sans frais selon les conditions d'utilisation PhishTank, sans garantie d'exactitude.

## Limites connues et cadre éthique

- **Suites faibles et OpenSSL 3** : `RC4`, `3DES`, `DES` et `EXPORT` ne sont pas testables avec OpenSSL 3 moderne (résultat `None` / « non testable ici ») ; le test de versions TLS ne propose pas la suite `NULL`.
- **Signal IA faible** : le certificat seul est un indice statistique fragile (`PR-AUC = 0,6914`, précision très faible en prévalence réelle 1 % / 0,1 % ; voir [docs/IA.md](docs/IA.md)).
- **Cadre éthique et passivité** : tester uniquement des domaines dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation. L'outil reste strictement **passif** (poignées de main TLS et lecture d'un en-tête HTTPS sur le port 443 en production, avec protection anti-SSRF et anti-DNS-rebinding).
