"""Tests unitaires pour la génération de rapports CSV et HTML."""
import csv
from datetime import datetime, timedelta, timezone

from tlsaudit.certificat import AnalyseCertificat, VerificationHSTS
from tlsaudit.rapport import COLONNES_CSV, Rapport
from tlsaudit.resultat import ResultatAudit


def _resultat_exemple() -> ResultatAudit:
    maintenant = datetime(2026, 6, 1, tzinfo=timezone.utc)
    cert = AnalyseCertificat(
        emetteur="CN=Test CA",
        date_debut=maintenant - timedelta(days=30),
        date_fin=maintenant + timedelta(days=60),
        noms=["example.com", "*.example.com"],
        chaine_valide=True,
        erreur_chaine="",
    )
    hsts = VerificationHSTS(
        present=True,
        duree=31536000,
        include_sous_domaines=True,
        preload=False,
    )
    return ResultatAudit(
        domaine="example.com",
        versions_acceptees={"1.0": True, "1.1": False, "1.2": True, "1.3": None},
        suites_testees={"RC4": False, "3DES": None},
        suites_faibles=["RC4"],
        certificat=cert,
        hsts=hsts,
        score=80,
        note="B",
        raisons=["-20 : TLS 1.0 ou 1.1 accepté"],
        score_phishing=0.12,
        erreur="",
        avertissements=[],
    )


def test_csv_colonnes_et_valeurs(tmp_path):
    chemin = tmp_path / "rapport.csv"
    r = _resultat_exemple()
    Rapport().generer_csv([r], str(chemin))

    with open(chemin, encoding="utf-8-sig", newline="") as f:
        lignes = list(csv.reader(f, delimiter=";"))

    assert lignes[0] == COLONNES_CSV
    assert len(lignes) == 2
    ligne = dict(zip(COLONNES_CSV, lignes[1]))
    assert ligne["domaine"] == "example.com"
    assert ligne["note"] == "B"
    assert ligne["score"] == "80"
    assert ligne["raisons"] == "TLS 1.0 ou 1.1 accepté (-20)"
    assert ligne["tls_1_0"] == "accepté"
    assert ligne["tls_1_1"] == "refusé"
    assert ligne["tls_1_2"] == "accepté"
    assert ligne["tls_1_3"] == "non testable"
    assert ligne["suites_faibles"] == "RC4"
    assert ligne["emetteur"] == "CN=Test CA"
    assert ligne["nom_correspond"] == "oui"
    assert ligne["chaine_valide"] == "oui"
    assert ligne["hsts_present"] == "oui"
    assert ligne["hsts_duree_jours"] == "365"
    assert ligne["score_phishing"] == "0.12"


def test_csv_neutralise_injection_formule_et_conserve_negatifs(tmp_path):
    chemin = tmp_path / "securite.csv"
    maintenant = datetime.now(timezone.utc)
    cert_expire = AnalyseCertificat(
        emetteur="=HYPERLINK(\"http://evil\")",
        date_debut=maintenant - timedelta(days=30),
        date_fin=maintenant - timedelta(days=5),
        noms=["site.test"],
        chaine_valide=False,
        erreur_chaine="+cmd",
    )
    r = ResultatAudit(
        domaine="site.test",
        versions_acceptees={"1.0": False, "1.1": False, "1.2": True, "1.3": True},
        certificat=cert_expire,
        hsts=VerificationHSTS(present=False),
        score=0,
        note="F",
        raisons=["Certificat expiré"],
        erreur="@SUM(1+1)",
    )
    Rapport().generer_csv([r], str(chemin))

    with open(chemin, encoding="utf-8-sig", newline="") as f:
        lignes = list(csv.reader(f, delimiter=";"))

    ligne = dict(zip(COLONNES_CSV, lignes[1]))
    assert ligne["emetteur"].startswith("'=")
    assert ligne["erreur"].startswith("'@")
    # jours_restants est négatif mais reste un nombre sans apostrophe
    jours = int(ligne["jours_restants"])
    assert jours < 0
    assert not ligne["jours_restants"].startswith("'")


def test_csv_domaine_injoignable_sans_plantage(tmp_path):
    chemin = tmp_path / "na.csv"
    r = ResultatAudit(
        domaine="injoignable.invalid",
        score=0,
        note="N/A",
        raisons=["Connexion impossible : timeout"],
        erreur="Connexion impossible : timeout",
    )
    Rapport().generer_csv([r], str(chemin))

    with open(chemin, encoding="utf-8-sig", newline="") as f:
        lignes = list(csv.reader(f, delimiter=";"))

    assert len(lignes) == 2
    ligne = dict(zip(COLONNES_CSV, lignes[1]))
    assert ligne["note"] == "N/A"
    assert ligne["emetteur"] == ""
    assert ligne["hsts_present"] == ""
    assert ligne["score_phishing"] == ""


def test_html_echappe_script_et_contient_domaines_et_notes(tmp_path):
    chemin = tmp_path / "rapport.html"
    r1 = _resultat_exemple()
    r2 = ResultatAudit(
        domaine="piege.test",
        score=0,
        note="N/A",
        raisons=["<script>alert(1)</script>"],
        erreur="<script>alert(1)</script>",
        avertissements=["<b>alerte</b>"],
    )
    Rapport().generer_html([r1, r2], str(chemin))

    contenu = chemin.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in contenu
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in contenu
    assert "<b>alerte</b>" not in contenu
    assert "example.com" in contenu
    assert "piege.test" in contenu
    assert ">B<" in contenu
    assert ">N/A<" in contenu
    assert "<details>" in contenu


def test_cli_output_retire_extension_et_refuse_ca_en_prod(tmp_path, monkeypatch):
    import audit

    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr("sys.argv", ["audit.py", "--domain", "example.com", "--ca", "ca.pem"])
    assert audit.main() == 2

    assert audit._nettoyer_nom_sortie(str(tmp_path / "mon_rapport.csv")) == str(tmp_path / "mon_rapport")
    assert audit._nettoyer_nom_sortie(str(tmp_path / "mon_rapport.HTML")) == str(tmp_path / "mon_rapport")


def test_cli_oserror_ecriture_rapport_retourne_1(tmp_path, monkeypatch, capsys):
    import audit
    from tlsaudit.auditeur import Auditeur

    monkeypatch.setattr(
        Auditeur,
        "lancer_audit",
        lambda self, domaines, rappel=None: [_resultat_exemple()],
    )
    chemin_invalide = tmp_path / "dossier_inexistant" / "rapport"
    monkeypatch.setattr(
        "sys.argv",
        ["audit.py", "--domain", "example.com", "--output", str(chemin_invalide), "--format", "csv"],
    )
    code = audit.main()
    assert code == 1
    assert "Erreur" in capsys.readouterr().err


def test_port_non_standard_affiche_dans_csv_et_html(tmp_path):
    r = _resultat_exemple()
    r.domaine = "localhost"
    r.port = 8441
    chemin_csv = tmp_path / "port.csv"
    chemin_html = tmp_path / "port.html"
    Rapport().generer_csv([r], str(chemin_csv))
    Rapport().generer_html([r], str(chemin_html))

    with open(chemin_csv, encoding="utf-8-sig", newline="") as f:
        lignes = list(csv.reader(f, delimiter=";"))
    assert lignes[1][0] == "localhost:8441"
    assert "localhost:8441" in chemin_html.read_text(encoding="utf-8")


