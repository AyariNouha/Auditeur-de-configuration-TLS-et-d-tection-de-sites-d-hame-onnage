"""Tests unitaires de l'Auditeur : validation et lecture des domaines."""
import pytest

from tlsaudit.auditeur import Auditeur, valider_domaine


@pytest.mark.parametrize("texte, attendu", [
    ("example.com", "example.com"),
    ("  Example.COM  ", "example.com"),
    ("sub.domain.example.co.uk", "sub.domain.example.co.uk"),
    ("example.com.", "example.com"),
    ("localhost", "localhost"),
])
def test_domaines_valides(texte, attendu):
    assert valider_domaine(texte) == attendu


@pytest.mark.parametrize("texte", [
    "", "example", "http://example.com", "exa mple.com", "-bad.com",
    "bad-.com", "a..com", "exam_ple.com", "example.com/page",
    "example.com:443", "x" * 64 + ".com", "; rm -rf /",
])
def test_domaines_invalides(texte):
    assert valider_domaine(texte) is None


def test_lire_domaines_ignore_les_lignes_invalides(tmp_path):
    fichier = tmp_path / "domaines.txt"
    fichier.write_text(
        "# commentaire\n"
        "example.com\n"
        "\n"
        "http://mauvais.com\n"
        "github.com\n"
        "EXAMPLE.com\n",       # doublon
        encoding="utf-8")
    valides, ignorees = Auditeur().lire_domaines(str(fichier))
    assert valides == ["example.com", "github.com"]
    assert ignorees == ["http://mauvais.com"]


def test_domaine_injoignable_donne_NA():
    # Le domaine de premier niveau .invalid ne peut jamais exister
    resultat = Auditeur().auditer_domaine("nom-inexistant.invalid")
    assert resultat.note == "N/A"
    assert "Connexion impossible" in resultat.erreur


def test_certificat_malforme_ne_plante_pas_et_donne_F(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from tlsaudit.certificat import VerificationHSTS

    # Construit un certificat avec BasicConstraints(ca=True, path_length=1),
    # puis patch le booléen ca=True -> ca=False dans le DER pour reproduire
    # l'anomalie réelle "path_length must be None when ca is False".
    cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "malforme.test")])
    maintenant = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - timedelta(days=1))
        .not_valid_after(maintenant + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(cle, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    # Séquence ASN.1 de BasicConstraints(ca=True, path_length=1) : 30 06 01 01 ff 02 01 01
    cible_asn1 = bytes.fromhex("30060101ff020101")
    malforme_asn1 = bytes.fromhex("3006010100020101")
    assert cible_asn1 in der
    der_malforme = der.replace(cible_asn1, malforme_asn1, 1)
    cert_malforme = x509.load_der_x509_certificate(der_malforme)

    monkeypatch.setattr(
        "tlsaudit.auditeur.tester_toutes_versions",
        lambda d, p: {"1.0": False, "1.1": False, "1.2": True, "1.3": True},
    )
    monkeypatch.setattr(
        "tlsaudit.auditeur.tester_suites_faibles",
        lambda d, p: {"RC4": None, "3DES": None, "DES": None, "EXPORT": None, "NULL": False},
    )
    monkeypatch.setattr(
        "tlsaudit.certificat._lire_certificat",
        lambda d, p, t: cert_malforme,
    )
    monkeypatch.setattr(
        "tlsaudit.certificat._verifier_chaine",
        lambda d, p, t, cafile=None: (False, "malformed"),
    )
    monkeypatch.setattr(
        "tlsaudit.auditeur.verifier_hsts",
        lambda d, p, t, ca_file=None: VerificationHSTS(present=False),
    )

    resultat = Auditeur().auditer_domaine("malforme.test")
    assert resultat.note == "F"
    assert resultat.certificat is None
    assert "Certificat introuvable" in resultat.raisons
    assert any("Certificat illisible" in av for av in resultat.avertissements)