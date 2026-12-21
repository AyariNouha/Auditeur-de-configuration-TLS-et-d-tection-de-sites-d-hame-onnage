# Détection IA du risque d'hameçonnage (`tlsaudit/ia.py`)

> **Avertissement important :** `score_phishing` est une **indication statistique** calculée uniquement à partir du certificat TLS et du nom de domaine enregistrable. Ce n'est **jamais une preuve** d'hameçonnage et il ne modifie **jamais** la note TLS (A à F).

---

## 1. Sources de données et licences (reproductibilité)

Collecte effectuée passivement par **handshake TLS uniquement** (port 443, aucune requête HTTP, aucune page ouverte) les 18 et 21 décembre 2026 via [scripts/collecter_donnees.py](../scripts/collecter_donnees.py) :

| Classe | Source | Volume collecté | Licence / Conditions |
| :--- | :--- | :---: | :--- |
| Légitimes (`0`) | **Tranco** (`list_id = N4J7W`, 17/12/2026, échantillonnage stratifié jusqu'au rang 1M) | 2 000 | Recherche académique ; agrège Cisco Umbrella (gratuit), Majestic (**CC BY 3.0**), CrUX (**CC BY-SA 4.0**) et Cloudflare Radar (**CC BY-NC 4.0 — usage académique non commercial**). |
| Phishing (`1`) | **Phishing.Database** (`phishing-domains-ACTIVE.txt`) | 1 252 (1 039 propres + 213 plateformes) | **MIT License**. |
| Phishing (`1`) | **PhishTank** (`online-valid.csv`) | 1 248 (961 propres + 287 plateformes) | **PhishTank Terms of Use** : les *Data* structurées sont utilisables sans frais (y compris usage commercial), **sans garantie d'exactitude**. |

Le jeu de données [data/dataset_phishing.csv](../data/dataset_phishing.csv) compte **4 500 lignes uniques** (0 doublon de `domaine_enregistrable`, aucune donnée personnelle). Les listes brutes restent en cache hors Git dans `data/brut/`.

---

## 2. Protocole anti-biais et anti-fuite

1. **Exclusion des plateformes partagées** : identifiées via la Public Suffix List avec domaines privés (`tldextract`, ex. `github.io`, `blogspot.*`, `r2.dev`, `firebaseapp.com`, `vercel.app`). Sur un hébergeur mutualisé, le certificat appartient à l'hébergeur et non à l'attaquant : le modèle principal est entraîné **sans elles** (4 000 domaines propres : 2 000 vs 2 000), et `DetecteurPhishing.predire()` retourne **`None`** pour ces domaines.
2. **Suppression de l'artefact de liste (`profondeur_sous_domaine`)** : Tranco (`filterPLD=on`) ne contient que des domaines racine, tandis que les flux phishing contiennent des sous-domaines. Garder `profondeur_sous_domaine` (moyenne `0,000` vs `0,392`) apprendrait un artefact de collecte. Elle est donc **retirée de l'entraînement** (conservée dans le CSV pour traçabilité) et les variables lexicales (`longueur_domaine`, `nb_tirets`, `ratio_chiffres`, `contient_mot_suspect`) sont calculées sur le **domaine enregistrable** pour les deux classes.
3. **Séparation groupée** : découpage **60 / 20 / 20** (2 400 / 800 / 800) et validation croisée **GroupKFold (5 plis)** groupés par `domaine_enregistrable`, avec calibration sigmoïde et choix des seuils **exclusivement sur la validation**.
4. **Déséquilibre & versions** : `compute_sample_weight("balanced")` à l'entraînement ; `scikit-learn==1.10.0` et `joblib==1.6.0` épinglés dans [requirements-ml.txt](../requirements-ml.txt) et [models/metriques.json](../models/metriques.json).

---

## 3. Résultats honnêtes sur le jeu de test (n = 800 domaines propres)

### Comparaison des modèles

| Modèle | Seuil | PR-AUC | ROC-AUC | Précision | Rappel | F1 | Brier | Matrice `[TN, FP, FN, TP]` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Naïf (classe majoritaire) | 0,5000 | 0,5075 | 0,5000 | 0,0000 | 0,0000 | 0,0000 | 0,5075 | `[394, 0, 406, 0]` |
| Régression logistique | 0,5000 | 0,6314 | 0,6283 | 0,6110 | 0,5222 | 0,5631 | 0,2384 | `[259, 135, 194, 212]` |
| Gradient Boosting (brut) | 0,5000 | 0,6914 | 0,6902 | 0,6476 | 0,6429 | 0,6452 | 0,2227 | `[252, 142, 145, 261]` |
| GB calibré (seuil 0,5) | 0,5000 | 0,6914 | 0,6902 | 0,6327 | 0,6872 | 0,6588 | 0,2228 | `[232, 162, 127, 279]` |
| GB calibré (seuil F1 val) | 0,4498 | 0,6914 | 0,6902 | 0,6119 | 0,7611 | 0,6784 | 0,2228 | `[198, 196, 97, 309]` |
| GB calibré (seuil ~90 % préc. val) | 0,8557 | 0,6914 | 0,6902 | 0,8649 | **0,0788** | 0,1445 | 0,2228 | `[389, 5, 374, 32]` |

- **GroupKFold (5 plis, seuil 0,5)** : PR-AUC = **0,7107 ± 0,0203**, ROC-AUC = **0,7163 ± 0,0263**, F1 = **0,6604 ± 0,0286**, Brier = **0,2154 ± 0,0077**.
- **Seuils de niveau de risque** (choisis sur validation) : `faible` (< `0,4498`), `moyen` (`0,4498` à `< 0,6297`), `eleve` (≥ `0,6297`).

### Ablation, test inter-sources et variante avec plateformes

| Expérience | PR-AUC | ROC-AUC | F1 | Précision | Rappel |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Ablation — Certificat seul (6 vars) | 0,6550 | 0,6656 | 0,6488 | 0,6164 | 0,6847 |
| Ablation — Nom seul (4 vars) | 0,6293 | 0,6208 | 0,5477 | 0,6246 | 0,4877 |
| Ablation — Les deux (10 vars) | **0,6914** | **0,6902** | 0,6452 | 0,6476 | 0,6429 |
| Inter-sources : PhishTank -> Phishing.Database | 0,7113 | 0,7094 | 0,6622 | 0,6650 | 0,6593 |
| Inter-sources : Phishing.Database -> PhishTank | 0,6549 | 0,6647 | 0,5811 | 0,6234 | 0,5442 |
| **Variante AVEC plateformes (biaisée, doc seule)** | **0,8017** | **0,7537** | **0,7348** | 0,6388 | 0,8646 |

### Importance par permutation sur le jeu de test (PR-AUC)

| Variable | Importance moyenne ± écart-type |
| :--- | :---: |
| `duree_validite_jours` | `+0,0857 ± 0,0101` |
| `longueur_domaine` | `+0,0561 ± 0,0096` |
| `ratio_chiffres` | `+0,0224 ± 0,0070` |
| `chaine_valide` | `+0,0200 ± 0,0058` |
| `nb_san` | `+0,0126 ± 0,0058` |
| `est_wildcard` | `+0,0041 ± 0,0017` |
| `contient_mot_suspect` | `+0,0041 ± 0,0040` |
| `age_certificat_jours` | `+0,0014 ± 0,0058` |
| `nb_tirets` | `+0,0013 ± 0,0017` |
| `est_ca_gratuit` | `+0,0001 ± 0,0003` |

---

## 4. Limites et biais documentés

1. **Signal faible du certificat seul** : avec `PR-AUC = 0,6914` et seulement **7,88 % de rappel** lorsque l'on exige ~90 % de précision sur validation (86,49 % sur test), le modèle distingue modérément les classes mais reste insuffisant pour décider seul.
2. **Impact du taux de base réel (théorème de Bayes)** : notre jeu est équilibré 50/50. Si le phishing ne représente que **1 %** des domaines audités, la précision attendue tombe à **1,52 %** au seuil F1 (`TPR=0,7611`, `FPR=0,4975`) et **2,28 %** au seuil élevé (`TPR=0,3695`, `FPR=0,1599`). À **0,1 %**, elle chute à **0,15 %** et **0,23 %** respectivement : en pratique, presque toutes les alertes seraient des faux positifs.
3. **Biais de survie (`age_certificat_jours`)** : les certificats phishing collectés sont paradoxalement plus âgés en moyenne que les légitimes (**76,6 j** contre **68,4 j**). En effet, **68,0 %** des domaines phishing candidats étaient déjà morts lors de la collecte (`5 312` échecs, majoritairement DNS inexistant) : les domaines encore en ligne appartiennent souvent à des campagnes plus durables ou à des sites légitimes compromis.
4. **Gonflement artificiel avec plateformes partagées** : inclure les 500 sous-domaines hébergés fait monter le PR-AUC à `0,8017` parce que Tranco n'en contient aucun ; c'est pourquoi le modèle principal les exclut et retourne `None`.
