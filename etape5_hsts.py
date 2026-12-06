"""Étape 5 : vérifier l'en-tête HSTS d'un domaine.

Utilisation :  python etape5_hsts.py github.com
"""
import sys

from tlsaudit.certificat import verifier_hsts


def main() -> None:
    domaine = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    print(f"Vérification HSTS de {domaine}:{port} ...")
    try:
        hsts = verifier_hsts(domaine, port)
    except OSError as erreur:
        print(f"Connexion impossible : {erreur}")
        return
    print(f"HSTS présent     : {'oui' if hsts.present else 'NON'}")
    if hsts.erreur:
        print(f"Raison           : {hsts.erreur}")
    if hsts.present:
        print(f"Durée            : {hsts.duree} s ({hsts.duree // 86400} jours)")
        print(f"includeSubDomains: {'oui' if hsts.include_sous_domaines else 'non'}")
        print(f"preload          : {'oui' if hsts.preload else 'non'}")
        print(f"Durée suffisante : {'oui' if hsts.duree_suffisante() else 'NON (moins de 180 jours)'}")


if __name__ == "__main__":
    main()