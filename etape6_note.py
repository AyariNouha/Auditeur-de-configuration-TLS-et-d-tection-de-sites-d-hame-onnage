"""Étape 6 : audit complet d'un domaine avec sa note.

Utilisation :  python etape6_note.py example.com
"""
import sys

from tlsaudit.certificat import analyser_certificat, verifier_hsts
from tlsaudit.connexion import (suites_faibles_acceptees,
                                tester_suites_faibles, tester_toutes_versions)
from tlsaudit.notation import Notation
from tlsaudit.resultat import ResultatAudit


def auditer(domaine: str, port: int = 443) -> ResultatAudit:
    """Fait tous les tests sur un domaine et calcule sa note."""
    resultat = ResultatAudit(domaine=domaine)
    try:
        resultat.versions_acceptees = tester_toutes_versions(domaine, port)
        resultat.suites_faibles = suites_faibles_acceptees(
            tester_suites_faibles(domaine, port))
        resultat.certificat = analyser_certificat(domaine, port)
        resultat.hsts = verifier_hsts(domaine, port)
    except OSError as erreur:
        resultat.erreur = f"Connexion impossible : {erreur}"
    Notation().noter(resultat)
    return resultat


def main() -> None:
    domaine = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    print(f"Audit de {domaine}:{port} ...")
    resultat = auditer(domaine, port)
    print(f"Note  : {resultat.note}   (score {resultat.score}/100)")
    print("Raisons :")
    for raison in resultat.raisons:
        print(f"  - {raison}")


if __name__ == "__main__":
    main()