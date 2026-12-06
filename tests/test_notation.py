"""Tests unitaires de la notation (lancer avec : python -m pytest)."""
from datetime import datetime, timedelta, timezone

import pytest

from tlsaudit.certificat import AnalyseCertificat, VerificationHSTS
from tlsaudit.notation import Notation
from tlsaudit.resultat import ResultatAudit


def faux_certificat(jours=60, noms=None, chaine=True, erreur=""):
    """Fabrique un certificat de test qui expire dans `jours` jours."""
    maintenant = datetime.now(timezone.utc)
    return AnalyseCertificat(
        emetteur="CN=Test",
        date_debut=maintenant - timedelta(days=30),
        date_fin=maintenant + timedelta(days=jours),
        noms=noms or ["site.test"],
        chaine_valide=chaine,
        erreur_chaine=erreur,
    )


def faux_resultat(**modifications):
    """Fabrique le résultat d'un site moderne, puis applique les modifications."""
    valeurs = dict(
        domaine="site.test",
        versions_acceptees={"1.0": False, "1.1": False, "1.2": True, "1.3": True},
        suites_faibles=[],
        certificat=faux_certificat(),
        hsts=VerificationHSTS(present=True, duree=31536000),
    )
    valeurs.update(modifications)
    return ResultatAudit(**valeurs)


def noter(**modifications):
    resultat = faux_resultat(**modifications)
    Notation().noter(resultat)
    return resultat


def test_site_moderne_donne_A():
    r = noter()
    assert (r.score, r.note) == (100, "A")


def test_tls10_et_sans_hsts_donne_C():
    r = noter(versions_acceptees={"1.0": True, "1.1": False, "1.2": True, "1.3": True},
              hsts=VerificationHSTS())
    assert (r.score, r.note) == (70, "C")


def test_suite_faible_retire_20_points():
    r = noter(suites_faibles=["NULL"])
    assert (r.score, r.note) == (80, "B")


def test_certificat_expire_donne_F():
    r = noter(certificat=faux_certificat(jours=-5, chaine=False,
                                         erreur="certificate has expired"))
    assert (r.score, r.note) == (0, "F")
    assert "Certificat expiré" in r.raisons


def test_mauvais_nom_donne_F():
    r = noter(certificat=faux_certificat(noms=["autre.test"]))
    assert r.note == "F"


def test_chaine_invalide_donne_F():
    r = noter(certificat=faux_certificat(chaine=False, erreur="self-signed certificate"))
    assert r.note == "F"
    assert "self-signed" in r.raisons[0]


def test_expiration_proche_retire_5_points():
    r = noter(certificat=faux_certificat(jours=10))
    assert r.score == 95


def test_hsts_court_retire_5_points():
    r = noter(hsts=VerificationHSTS(present=True, duree=3600))
    assert r.score == 95


def test_version_non_testable_sans_penalite():
    r = noter(versions_acceptees={"1.0": None, "1.1": None, "1.2": True, "1.3": True})
    assert r.score == 100


def test_domaine_injoignable_donne_NA():
    r = noter(erreur="Connexion impossible", certificat=None)
    assert r.note == "N/A"


@pytest.mark.parametrize("score, lettre", [
    (100, "A"), (90, "A"), (89, "B"), (75, "B"), (74, "C"),
    (60, "C"), (59, "D"), (40, "D"), (39, "E"), (0, "E"),
])
def test_limites_des_lettres(score, lettre):
    assert Notation().score_vers_lettre(score) == lettre