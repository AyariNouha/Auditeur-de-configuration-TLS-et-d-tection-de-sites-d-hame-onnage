"""Étape 2 : tester les versions TLS acceptées par un serveur.

Utilisation :  python etape2_versions.py example.com
               python etape2_versions.py tls-v1-0.badssl.com 1010
"""
import sys

from tlsaudit.connexion import tester_toutes_versions

TEXTES = {True: "accepté", False: "refusé", None: "non testable ici"}


def main() -> None:
    domaine = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    print(f"Test des versions TLS de {domaine}:{port} ...")
    try:
        resultats = tester_toutes_versions(domaine, port)
    except OSError as erreur:
        print(f"Connexion impossible : {erreur}")
        return
    for nom, resultat in resultats.items():
        print(f"  TLS {nom} : {TEXTES[resultat]}")


if __name__ == "__main__":
    main()