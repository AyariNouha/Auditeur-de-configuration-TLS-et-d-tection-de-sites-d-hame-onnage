# Documentation de l'API REST TLS-Audit

L'API est implémentée avec **FastAPI** ([api/main.py](../api/main.py)) et utilise par défaut le mode **production** (anti-SSRF strict, port `443` uniquement).

## Démarrage local

```bash
# Mode production (par défaut)
uvicorn api.main:app --host 127.0.0.1 --port 8000

# Mode développement (autorise localhost, ports personnalisés et CA de test)
set TLS_AUDIT_MODE=dev
set TLS_AUDIT_CA_FILE=data/ca_test.pem
set ALLOWED_ORIGINS=http://localhost:3000
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

## Endpoints

### `GET /health`
Vérifie la disponibilité de l'API et le chargement du modèle IA.

```json
{
  "status": "ok",
  "mode": "production",
  "modele_ia_charge": true
}
```

### `POST /audit`
Lance un audit TLS passif sur un seul domaine public.

#### Requête
```json
{
  "domaine": "example.com",
  "confirme_autorisation": true
}
```
- `confirme_autorisation` doit valoir `true` (sinon **HTTP 422**).
- `port` (optionnel, défaut `443`) est refusé si `!= 443` en production (**HTTP 400**).

#### Réponse `200 OK`
```json
{
  "domaine": "example.com",
  "port": 443,
  "versions_acceptees": {
    "1.0": false,
    "1.1": false,
    "1.2": true,
    "1.3": true
  },
  "suites_testees": {
    "RC4": null,
    "3DES": null,
    "DES": null,
    "EXPORT": null,
    "NULL": false
  },
  "certificat": {
    "emetteur": "CN=...",
    "date_debut": "2026-08-30T00:00:00+00:00",
    "date_fin": "2027-02-22T23:59:59+00:00",
    "jours_restants": 64,
    "noms": ["example.com"],
    "nom_correspond": true,
    "chaine_valide": true,
    "erreur_chaine": ""
  },
  "hsts": {
    "present": true,
    "duree_jours": 365,
    "include_sous_domaines": true,
    "preload": false,
    "erreur": ""
  },
  "score": 100,
  "note": "A",
  "raisons": ["Aucun problème détecté"],
  "score_phishing": 0.142,
  "niveau_risque": "faible",
  "erreur": "",
  "avertissements": []
}
```
- `score_phishing` correspond à l'**Indice de ressemblance avec des certificats de phishing** (*Indice à faible fiabilité, pas une preuve*). Il vaut `null` si le domaine est sur une plateforme partagée ou si le modèle est absent.
- Un domaine valide mais injoignable (DNS introuvable, connexion impossible) renvoie **HTTP 200** avec `"note": "N/A"`, `"certificat": null`, `"hsts": null` et `"erreur"` renseigné.

#### Codes d'erreur et protections
| Code | Cause |
| :---: | :--- |
| `400` | Cible bloquée par l'anti-SSRF (IP privée, `localhost`, nom sans point, suffixe réservé, port interdit). |
| `422` | `confirme_autorisation` manquant ou `false`, ou payload invalide. |
| `429` | Limite de débit dépassée (**10 requêtes / minute / IP**). |
| `503` | Concurrence globale atteinte (**4 audits simultanés maximum**). |
| `504` | Délai maximal d'audit dépassé (**45 secondes**). |

Cache mémoire actif pendant **10 minutes** par couple `(domaine, port)`.
