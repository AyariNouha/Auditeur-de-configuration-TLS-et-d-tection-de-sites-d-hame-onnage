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