"""Entraînement, calibration et évaluation honnête du détecteur de phishing TLS.

Règles méthodologiques :
- Variables : uniquement les 10 caractéristiques du certificat et du domaine enregistrable
  (SANS profondeur_sous_domaine, plateforme_partagee, source, domaine, label).
- Jeu principal : domaines propres uniquement (plateforme_partagee == 0).
- Variante comparée : avec les 500 domaines sur plateformes partagées (documentation).
- Découpage par domaine enregistrable : 60 % train / 20 % validation / 20 % test,
  plus GroupKFold à 5 plis pour les écarts-types.
- Calibration sigmoïde sur le jeu de validation + score de Brier.
- Seuils choisis uniquement sur la validation, jamais sur le test.
- Comparaison : naïf, régression logistique, gradient boosting, ablation, inter-sources.

Usage :
    python scripts/entrainer_modele.py
"""
import argparse
import json
import os
import sys

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold, GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

RACINE_PROJET = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RACINE_PROJET not in sys.path:
    sys.path.insert(0, RACINE_PROJET)

from tlsaudit.ia import NOMS_CARACTERISTIQUES

CHEMIN_DATASET = os.path.join(RACINE_PROJET, "data", "dataset_phishing.csv")
CHEMIN_MODELE = os.path.join(RACINE_PROJET, "models", "phishing_gb.joblib")
CHEMIN_METRIQUES = os.path.join(RACINE_PROJET, "models", "metriques.json")

VARS_CERTIFICAT = [
    "age_certificat_jours",
    "duree_validite_jours",
    "est_ca_gratuit",
    "nb_san",
    "est_wildcard",
    "chaine_valide",
]
VARS_NOM = [
    "longueur_domaine",
    "nb_tirets",
    "ratio_chiffres",
    "contient_mot_suspect",
]


def decouper_train_val_test(
    df: pd.DataFrame, graine: int = 42
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Découpe 60/20/20 groupé par `domaine_enregistrable` (zéro fuite)."""
    groupes = df["domaine_enregistrable"]
    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=graine)
    idx_trainval, idx_test = next(gss_test.split(df, df["label"], groups=groupes))
    df_tv = df.iloc[idx_trainval].reset_index(drop=True)
    df_test = df.iloc[idx_test].reset_index(drop=True)

    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=graine)
    idx_train, idx_val = next(
        gss_val.split(df_tv, df_tv["label"], groups=df_tv["domaine_enregistrable"])
    )
    df_train = df_tv.iloc[idx_train].reset_index(drop=True)
    df_val = df_tv.iloc[idx_val].reset_index(drop=True)
    return df_train, df_val, df_test


def evaluer_predictions(
    y_true: np.ndarray, y_prob: np.ndarray, seuil: float = 0.5
) -> dict:
    """Calcule précision, rappel, F1, PR-AUC, ROC-AUC, Brier et matrice de confusion."""
    y_pred = (y_prob >= seuil).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "seuil": round(float(seuil), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "rappel": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "brier": round(float(brier_score_loss(y_true, y_prob)), 4),
        "matrice_confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def choisir_seuils_sur_validation(y_val: np.ndarray, prob_val: np.ndarray) -> dict:
    """Choisit les seuils (F1 optimal, précision 90 %, niveaux de risque) sur validation."""
    precisions, rappels, seuils = precision_recall_curve(y_val, prob_val)
    # precision_recall_curve retourne len(seuils) == len(precisions) - 1
    p_s = precisions[:-1]
    r_s = rappels[:-1]

    f1_s = np.where((p_s + r_s) > 0, 2 * p_s * r_s / (p_s + r_s), 0.0)
    idx_f1 = int(np.argmax(f1_s))
    seuil_f1 = float(seuils[idx_f1])

    # Seuil visant >= 90 % de précision sur validation (avec un minimum de support)
    eligibles_90 = [
        (float(seuils[i]), float(p_s[i]), float(r_s[i]))
        for i in range(len(seuils))
        if p_s[i] >= 0.90 and r_s[i] > 0.01
    ]
    if eligibles_90:
        seuil_90, prec_val_90, rap_val_90 = eligibles_90[0]
        cible_90_atteignable = True
    else:
        # Si 90 % n'est pas atteignable de façon fiable, prendre la meilleure précision
        # atteignable tout en conservant au moins 5 % de rappel
        eligibles_repli = [
            (float(seuils[i]), float(p_s[i]), float(r_s[i]))
            for i in range(len(seuils))
            if r_s[i] >= 0.05
        ]
        seuil_90, prec_val_90, rap_val_90 = max(
            eligibles_repli, key=lambda t: (t[1], t[2])
        )
        cible_90_atteignable = False

    # Seuils de niveau de risque choisis sur validation :
    # - faible : < seuil_moyen (max F1 / point d'équilibre validation)
    # - moyen  : [seuil_moyen, seuil_eleve)
    # - élevé  : >= seuil_eleve (meilleur seuil >= 75 % de précision avec rappel >= 10 %, ou 0.70)
    eligibles_eleve = [
        (float(seuils[i]), float(p_s[i]), float(r_s[i]))
        for i in range(len(seuils))
        if p_s[i] >= 0.75 and r_s[i] >= 0.10
    ]
    if eligibles_eleve:
        seuil_eleve = max(seuil_f1 + 0.05, eligibles_eleve[0][0])
    else:
        seuil_eleve = max(seuil_f1 + 0.10, 0.70)
    seuil_eleve = min(0.95, round(seuil_eleve, 4))
    seuil_moyen = round(min(seuil_f1, seuil_eleve - 0.05), 4)

    return {
        "seuil_f1_val": round(seuil_f1, 4),
        "seuil_prec_90_val": round(seuil_90, 4),
        "cible_90_atteignable_sur_val": cible_90_atteignable,
        "precision_val_au_seuil_90": round(prec_val_90, 4),
        "rappel_val_au_seuil_90": round(rap_val_90, 4),
        "seuils_risque": {
            "moyen": seuil_moyen,
            "eleve": seuil_eleve,
        },
    }


def precision_attendue_bayes(tpr: float, fpr: float, prevalence: float) -> float:
    """Calcule la précision réelle attendue pour une prévalence donnée (Bayes)."""
    numerateur = prevalence * tpr
    denominateur = numerateur + (1.0 - prevalence) * fpr
    if denominateur == 0:
        return 0.0
    return round(float(numerateur / denominateur), 4)


def entrainer_et_evaluer_jeu(
    df: pd.DataFrame, nom_jeu: str, graine: int = 42
) -> tuple[object, dict, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Entraîne, calibre et évalue le modèle complet sur un jeu de données."""
    df_train, df_val, df_test = decouper_train_val_test(df, graine=graine)
    assert set(df_train["domaine_enregistrable"]).isdisjoint(df_test["domaine_enregistrable"])
    assert set(df_val["domaine_enregistrable"]).isdisjoint(df_test["domaine_enregistrable"])

    x_train = df_train[NOMS_CARACTERISTIQUES].to_numpy()
    y_train = df_train["label"].to_numpy()
    x_val = df_val[NOMS_CARACTERISTIQUES].to_numpy()
    y_val = df_val["label"].to_numpy()
    x_test = df_test[NOMS_CARACTERISTIQUES].to_numpy()
    y_test = df_test["label"].to_numpy()

    poids_train = compute_sample_weight("balanced", y_train)

    # 1. Modèle naïf (classe majoritaire)
    naif = DummyClassifier(strategy="most_frequent")
    naif.fit(x_train, y_train)
    prob_naif = naif.predict_proba(x_test)[:, 1]

    # 2. Régression logistique (référence linéaire simple)
    reg_log = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=1000, random_state=graine)),
    ])
    reg_log.fit(x_train, y_train)
    prob_log = reg_log.predict_proba(x_test)[:, 1]

    # 3. Gradient Boosting brut + calibré sur la validation
    gb = GradientBoostingClassifier(
        n_estimators=150,
        learning_rate=0.05,
        max_depth=3,
        min_samples_leaf=20,
        subsample=0.8,
        random_state=graine,
    )
    gb.fit(x_train, y_train, sample_weight=poids_train)
    prob_gb_brut = gb.predict_proba(x_test)[:, 1]

    calibre = CalibratedClassifierCV(FrozenEstimator(gb), method="sigmoid")
    calibre.fit(x_val, y_val)
    prob_gb_cal_val = calibre.predict_proba(x_val)[:, 1]
    prob_gb_cal_test = calibre.predict_proba(x_test)[:, 1]

    info_seuils = choisir_seuils_sur_validation(y_val, prob_gb_cal_val)
    seuil_f1 = info_seuils["seuil_f1_val"]
    seuil_90 = info_seuils["seuil_prec_90_val"]

    eval_test_f1 = evaluer_predictions(y_test, prob_gb_cal_test, seuil=seuil_f1)
    eval_test_90 = evaluer_predictions(y_test, prob_gb_cal_test, seuil=seuil_90)
    eval_test_05 = evaluer_predictions(y_test, prob_gb_cal_test, seuil=0.5)

    mc = eval_test_f1["matrice_confusion"]
    fpr = mc["fp"] / max(1, mc["fp"] + mc["tn"])
    tpr = eval_test_f1["rappel"]
    mc_eleve = evaluer_predictions(
        y_test, prob_gb_cal_test, seuil=info_seuils["seuils_risque"]["eleve"]
    )["matrice_confusion"]
    fpr_eleve = mc_eleve["fp"] / max(1, mc_eleve["fp"] + mc_eleve["tn"])
    tpr_eleve = mc_eleve["tp"] / max(1, mc_eleve["tp"] + mc_eleve["fn"])

    resultats = {
        "jeu": nom_jeu,
        "tailles": {"train": len(df_train), "val": len(df_val), "test": len(df_test)},
        "modeles_test": {
            "naif_majoritaire": evaluer_predictions(y_test, prob_naif, seuil=0.5),
            "regression_logistique": evaluer_predictions(y_test, prob_log, seuil=0.5),
            "gb_non_calibre": evaluer_predictions(y_test, prob_gb_brut, seuil=0.5),
            "gb_calibre_seuil_0_5": eval_test_05,
            "gb_calibre_seuil_val_f1": eval_test_f1,
            "gb_calibre_seuil_val_prec90": eval_test_90,
        },
        "seuils_validation": info_seuils,
        "precision_reelle_bayes": {
            "au_seuil_f1": {
                "tpr": round(tpr, 4),
                "fpr": round(fpr, 4),
                "prevalence_1_pct": precision_attendue_bayes(tpr, fpr, 0.01),
                "prevalence_0_1_pct": precision_attendue_bayes(tpr, fpr, 0.001),
            },
            "au_seuil_eleve": {
                "tpr": round(tpr_eleve, 4),
                "fpr": round(fpr_eleve, 4),
                "prevalence_1_pct": precision_attendue_bayes(tpr_eleve, fpr_eleve, 0.01),
                "prevalence_0_1_pct": precision_attendue_bayes(tpr_eleve, fpr_eleve, 0.001),
            },
        },
    }
    return calibre, resultats, df_train, df_val, df_test


def validation_croisee_groupkfold(df: pd.DataFrame, graine: int = 42) -> dict:
    """GroupKFold à 5 plis sur `domaine_enregistrable` pour moyenne et écart-type."""
    gkf = GroupKFold(n_splits=5)
    x = df[NOMS_CARACTERISTIQUES].to_numpy()
    y = df["label"].to_numpy()
    groupes = df["domaine_enregistrable"].to_numpy()

    metriques_plis = []
    for idx_tr, idx_te in gkf.split(x, y, groups=groupes):
        poids = compute_sample_weight("balanced", y[idx_tr])
        gb = GradientBoostingClassifier(
            n_estimators=150, learning_rate=0.05, max_depth=3,
            min_samples_leaf=20, subsample=0.8, random_state=graine,
        )
        gb.fit(x[idx_tr], y[idx_tr], sample_weight=poids)
        prob = gb.predict_proba(x[idx_te])[:, 1]
        metriques_plis.append(evaluer_predictions(y[idx_te], prob, seuil=0.5))

    resume = {}
    for cle in ("precision", "rappel", "f1", "pr_auc", "roc_auc", "brier"):
        vals = [m[cle] for m in metriques_plis]
        resume[cle] = {
            "moyenne": round(float(np.mean(vals)), 4),
            "ecart_type": round(float(np.std(vals)), 4),
        }
    return resume


def etude_ablation(
    df_train: pd.DataFrame, df_test: pd.DataFrame, graine: int = 42
) -> dict:
    """Compare (a) certificat seul, (b) nom seul, (c) les deux sur le même split."""
    y_train = df_train["label"].to_numpy()
    y_test = df_test["label"].to_numpy()
    poids = compute_sample_weight("balanced", y_train)
    experiences = {
        "certificat_seul": VARS_CERTIFICAT,
        "nom_seul": VARS_NOM,
        "toutes_variables": NOMS_CARACTERISTIQUES,
    }
    res = {}
    for nom, cols in experiences.items():
        gb = GradientBoostingClassifier(
            n_estimators=150, learning_rate=0.05, max_depth=3,
            min_samples_leaf=20, subsample=0.8, random_state=graine,
        )
        gb.fit(df_train[cols].to_numpy(), y_train, sample_weight=poids)
        prob = gb.predict_proba(df_test[cols].to_numpy())[:, 1]
        res[nom] = evaluer_predictions(y_test, prob, seuil=0.5)
    return res


def evaluation_inter_sources(df_propres: pd.DataFrame, graine: int = 42) -> dict:
    """Entraîne sur PhishTank -> teste sur Phishing.Database, et inversement.

    Les domaines légitimes sont séparés en deux moitiés disjointes par domaine
    enregistrable pour garantir zéro fuite entre entraînement et test.
    """
    legit = df_propres[df_propres["label"] == 0].reset_index(drop=True)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=graine)
    idx_a, idx_b = next(gss.split(legit, groups=legit["domaine_enregistrable"]))
    legit_a = legit.iloc[idx_a]
    legit_b = legit.iloc[idx_b]

    pt = df_propres[(df_propres["label"] == 1) & (df_propres["source"] == "phishtank")]
    pdb = df_propres[(df_propres["label"] == 1) & (df_propres["source"] == "phishing_database")]

    scenarios = {
        "train_phishtank_test_phishing_database": (
            pd.concat([legit_a, pt], ignore_index=True),
            pd.concat([legit_b, pdb], ignore_index=True),
        ),
        "train_phishing_database_test_phishtank": (
            pd.concat([legit_b, pdb], ignore_index=True),
            pd.concat([legit_a, pt], ignore_index=True),
        ),
    }
    res = {}
    for nom, (d_tr, d_te) in scenarios.items():
        y_tr = d_tr["label"].to_numpy()
        y_te = d_te["label"].to_numpy()
        poids = compute_sample_weight("balanced", y_tr)
        gb = GradientBoostingClassifier(
            n_estimators=150, learning_rate=0.05, max_depth=3,
            min_samples_leaf=20, subsample=0.8, random_state=graine,
        )
        gb.fit(d_tr[NOMS_CARACTERISTIQUES].to_numpy(), y_tr, sample_weight=poids)
        prob = gb.predict_proba(d_te[NOMS_CARACTERISTIQUES].to_numpy())[:, 1]
        res[nom] = {
            "n_train": len(d_tr),
            "n_test": len(d_te),
            **evaluer_predictions(y_te, prob, seuil=0.5),
        }
    return res


def calculer_importance_permutation(
    modele, df_test: pd.DataFrame, graine: int = 42
) -> list[dict]:
    """Calcule l'importance par permutation (PR-AUC) sur le jeu de test."""
    imp = permutation_importance(
        modele,
        df_test[NOMS_CARACTERISTIQUES].to_numpy(),
        df_test["label"].to_numpy(),
        scoring="average_precision",
        n_repeats=15,
        random_state=graine,
    )
    lignes = [
        {
            "variable": nom,
            "importance_moyenne": round(float(imp.importances_mean[i]), 4),
            "ecart_type": round(float(imp.importances_std[i]), 4),
        }
        for i, nom in enumerate(NOMS_CARACTERISTIQUES)
    ]
    lignes.sort(key=lambda x: x["importance_moyenne"], reverse=True)
    return lignes


def main() -> int:
    parseur = argparse.ArgumentParser(description="Entraîne le détecteur de phishing TLS.")
    parseur.add_argument("--dataset", default=CHEMIN_DATASET)
    parseur.add_argument("--modele", default=CHEMIN_MODELE)
    parseur.add_argument("--metriques", default=CHEMIN_METRIQUES)
    args = parseur.parse_args()

    df = pd.read_csv(args.dataset)
    df_propres = df[df["plateforme_partagee"] == 0].reset_index(drop=True)

    # 1. Modèle principal (SANS plateformes partagées)
    modele_principal, res_principal, df_tr, df_val, df_te = entrainer_et_evaluer_jeu(
        df_propres, "domaines_propres_sans_plateformes"
    )
    gkf_5 = validation_croisee_groupkfold(df_propres)
    ablation = etude_ablation(df_tr, df_te)
    inter_sources = evaluation_inter_sources(df_propres)
    importance = calculer_importance_permutation(modele_principal, df_te)

    # 2. Variante comparée (AVEC les 500 domaines sur plateformes partagées)
    _, res_variante, _, _, _ = entrainer_et_evaluer_jeu(
        df, "variante_avec_plateformes_partagees"
    )

    os.makedirs(os.path.dirname(os.path.abspath(args.modele)), exist_ok=True)
    joblib.dump(modele_principal, args.modele)

    metriques_completes = {
        "versions": {
            "scikit_learn": sklearn.__version__,
            "joblib": joblib.__version__,
            "python": sys.version.split()[0],
        },
        "variables_entrainement": NOMS_CARACTERISTIQUES,
        "principal": res_principal,
        "groupkfold_5_plis": gkf_5,
        "ablation": ablation,
        "inter_sources": inter_sources,
        "importance_permutation_test": importance,
        "variante_avec_plateformes": res_variante,
        "seuils_risque": res_principal["seuils_validation"]["seuils_risque"],
    }
    with open(args.metriques, "w", encoding="utf-8") as f:
        json.dump(metriques_completes, f, ensure_ascii=False, indent=2)

    print("=== Modèles sur le jeu de test (domaines propres) ===")
    for nom, m in res_principal["modeles_test"].items():
        print(
            f"  {nom:<28} PR-AUC={m['pr_auc']:.4f} ROC-AUC={m['roc_auc']:.4f} "
            f"P={m['precision']:.4f} R={m['rappel']:.4f} F1={m['f1']:.4f} Brier={m['brier']:.4f}"
        )
    print("\n=== GroupKFold 5 plis ===")
    print(gkf_5)
    print("\n=== Ablation ===")
    for nom, m in ablation.items():
        print(f"  {nom:<20} PR-AUC={m['pr_auc']:.4f} ROC-AUC={m['roc_auc']:.4f} F1={m['f1']:.4f}")
    print("\n=== Inter-sources ===")
    for nom, m in inter_sources.items():
        print(f"  {nom:<40} PR-AUC={m['pr_auc']:.4f} ROC-AUC={m['roc_auc']:.4f} F1={m['f1']:.4f}")
    print("\n=== Importance par permutation (test, PR-AUC) ===")
    for item in importance:
        print(f"  {item['variable']:<24} {item['importance_moyenne']:+.4f} +/- {item['ecart_type']:.4f}")
    print("\n=== Variante AVEC plateformes (comparaison seule) ===")
    m_var = res_variante["modeles_test"]["gb_calibre_seuil_val_f1"]
    print(f"  PR-AUC={m_var['pr_auc']:.4f} ROC-AUC={m_var['roc_auc']:.4f} F1={m_var['f1']:.4f}")
    print(f"\nModèle sauvegardé : {args.modele}")
    print(f"Métriques écrites : {args.metriques}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
