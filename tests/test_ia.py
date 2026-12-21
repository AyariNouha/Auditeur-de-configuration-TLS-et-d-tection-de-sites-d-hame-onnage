"""Tests unitaires du module IA (PSL, extraction anti-artefact et prédiction)."""
from datetime import datetime, timedelta, timezone

import joblib
from sklearn.ensemble import GradientBoostingClassifier

from scripts.collecter_donnees import _ip_est_publique
from tlsaudit.certificat import AnalyseCertificat
from tlsaudit.ia import (
    DetecteurPhishing,
    NOMS_CARACTERISTIQUES,
    domaine_enregistrable,
    est_plateforme_partagee,
    profondeur_sous_domaine,
)


def _cert_test(
    emetteur: str = "CN=Let's Encrypt R11,O=Let's Encrypt",
    age_jours: int = 5,
    validite_jours: int = 90,
    noms: list[str] | None = None,
    chaine_valide: bool = True,
) -> AnalyseCertificat:
    maintenant = datetime.now(timezone.utc)
    debut = maintenant - timedelta(days=age_jours)
    fin = debut + timedelta(days=validite_jours)
    return AnalyseCertificat(
        emetteur=emetteur,
        date_debut=debut,
        date_fin=fin,
        noms=noms if noms is not None else ["login-secure.example.com"],
        chaine_valide=chaine_valide,
        erreur_chaine="" if chaine_valide else "self-signed",
    )


def test_extraction_caracteristiques_sur_domaine_enregistrable():
    cert = _cert_test(
        emetteur="O=Let's Encrypt,CN=R10",
        age_jours=10,
        validite_jours=90,
        noms=["*.login-123.example.com", "login-123.example.com"],
        chaine_valide=True,
    )
    # Le sous-domaine "auth.login." ne doit PAS gonfler longueur_domaine/mots suspects :
    # les variables lexicales sont calculées sur le domaine enregistrable "mon-site-9.co.uk".
    vecteur = DetecteurPhishing.extraire_caracteristiques(
        cert, "auth.login.mon-site-9.co.uk"
    )
    assert len(vecteur) == len(NOMS_CARACTERISTIQUES) == 10
    valeurs = dict(zip(NOMS_CARACTERISTIQUES, vecteur))
    assert valeurs["age_certificat_jours"] >= 9
    assert valeurs["duree_validite_jours"] == 90
    assert valeurs["est_ca_gratuit"] == 1.0
    assert valeurs["nb_san"] == 2.0
    assert valeurs["est_wildcard"] == 1.0
    assert valeurs["longueur_domaine"] == float(len("mon-site-9.co.uk"))
    assert valeurs["nb_tirets"] == 2.0
    assert valeurs["ratio_chiffres"] == round(1 / len("mon-site-9.co.uk"), 4)
    assert valeurs["contient_mot_suspect"] == 0.0
    assert valeurs["chaine_valide"] == 1.0
    assert profondeur_sous_domaine("auth.login.mon-site-9.co.uk") == 2


def test_domaine_enregistrable_et_plateforme_partagee_psl():
    assert domaine_enregistrable("a.b.example.com") == "example.com"
    assert domaine_enregistrable("login.sub.bank.co.uk") == "bank.co.uk"
    assert domaine_enregistrable("nacso.org.na") == "nacso.org.na"
    assert est_plateforme_partagee("evil-login.github.io") is True
    assert est_plateforme_partagee("foo.blogspot.com") is True
    assert est_plateforme_partagee("pub-123.r2.dev") is True
    assert est_plateforme_partagee("example.com") is False


def test_modele_absent_retourne_none(tmp_path):
    detecteur = DetecteurPhishing(chemin_modele=str(tmp_path / "inexistant.joblib"))
    assert detecteur.modele is None
    assert detecteur.predire(_cert_test(), "example.com") is None


def test_prediction_avec_mini_modele_et_exclusion_plateforme_partagee(tmp_path):
    x_train = [
        [300, 365, 0, 5, 1, 11, 0, 0.0, 0, 1],
        [250, 365, 0, 4, 0, 10, 0, 0.0, 0, 1],
        [2, 90, 1, 1, 0, 32, 3, 0.15, 1, 1],
        [1, 90, 1, 1, 0, 28, 2, 0.1, 1, 0],
    ]
    y_train = [0, 0, 1, 1]
    modele = GradientBoostingClassifier(n_estimators=10, random_state=42)
    modele.fit(x_train, y_train)

    chemin_modele = tmp_path / "mini.joblib"
    joblib.dump(modele, chemin_modele)

    detecteur = DetecteurPhishing(chemin_modele=str(chemin_modele))
    assert detecteur.modele is not None
    score = detecteur.predire(_cert_test(age_jours=2), "login-123.example.com")
    assert isinstance(score, float)
    assert 0.0 <= score <= 1.0
    assert detecteur.predire(None, "example.com") is None
    # Sur plateforme partagée PSL, predire() doit impérativement retourner None
    assert detecteur.predire(_cert_test(), "evil-login.github.io") is None
    assert detecteur.predire(_cert_test(), "phish.blogspot.com") is None
    assert detecteur.niveau_risque(None) is None
    assert detecteur.niveau_risque(0.10) == "faible"
    assert detecteur.niveau_risque(0.50) == "moyen"
    assert detecteur.niveau_risque(0.85) == "eleve"


def test_auditeur_calcule_score_phishing_sans_modifier_note(monkeypatch):
    from tlsaudit.auditeur import Auditeur
    from tlsaudit.certificat import VerificationHSTS

    cert_valide = _cert_test(
        emetteur="O=DigiCert",
        age_jours=60,
        validite_jours=365,
        noms=["example.com"],
        chaine_valide=True,
    )
    monkeypatch.setattr(
        "tlsaudit.auditeur.tester_toutes_versions",
        lambda d, p: {"1.0": False, "1.1": False, "1.2": True, "1.3": True},
    )
    monkeypatch.setattr(
        "tlsaudit.auditeur.tester_suites_faibles",
        lambda d, p: {"RC4": None, "3DES": None, "DES": None, "EXPORT": None, "NULL": False},
    )
    monkeypatch.setattr(
        "tlsaudit.auditeur.analyser_certificat",
        lambda d, p, t, ca_file=None: cert_valide,
    )
    monkeypatch.setattr(
        "tlsaudit.auditeur.verifier_hsts",
        lambda d, p, t, ca_file=None: VerificationHSTS(present=True, duree=31536000),
    )

    resultat = Auditeur().auditer_domaine("example.com")
    assert resultat.note == "A"
    assert resultat.score == 100
    assert resultat.score_phishing is not None
    assert 0.0 <= resultat.score_phishing <= 1.0

    # Sur une plateforme partagée, score_phishing reste None
    cert_plat = _cert_test(noms=["evil.github.io"], chaine_valide=True)
    monkeypatch.setattr(
        "tlsaudit.auditeur.analyser_certificat",
        lambda d, p, t, ca_file=None: cert_plat,
    )
    res_plat = Auditeur().auditer_domaine("evil.github.io")
    assert res_plat.note == "A"
    assert res_plat.score_phishing is None


def test_ip_est_publique_bloque_adresses_internes():
    assert _ip_est_publique("127.0.0.1") is False
    assert _ip_est_publique("10.0.0.1") is False
    assert _ip_est_publique("192.168.1.10") is False
    assert _ip_est_publique("169.254.169.254") is False
    assert _ip_est_publique("100.64.0.1") is False
    assert _ip_est_publique("::1") is False
    assert _ip_est_publique("::ffff:127.0.0.1") is False
    assert _ip_est_publique("93.184.216.34") is True
