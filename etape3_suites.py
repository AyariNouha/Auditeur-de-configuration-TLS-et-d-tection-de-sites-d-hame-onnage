"""Étape 3 : détecter les suites de chiffrement faibles acceptées.

Utilisation :  python etape3_suites.py example.com
"""
import sys

from tlsaudit.connexion import suites_faibles_acceptees, tester_suites_faibles

TEXTES = {True: "ACCEPTÉ (danger)", False: "refusé (bien)",
          None: "non testable ici"}


def main() -> None:
    domaine = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    print(f"Test des suites faibles de {domaine}:{port} ...")
    try:
        resultats = tester_suites_faibles(domaine, port)
    except OSError as erreur:
        print(f"Connexion impossible : {erreur}")
        return
    for nom, resultat in resultats.items():
        print(f"  {nom:<7}: {TEXTES[resultat]}")
    faibles = suites_faibles_acceptees(resultats)
    print("Suites faibles acceptées :", ", ".join(faibles) if faibles else "aucune")


if __name__ == "__main__":
    main()