"""Étape 4 : analyser le certificat d'un domaine.

Utilisation :  python etape4_certificat.py example.com
"""
import sys

from tlsaudit.certificat import analyser_certificat


def main() -> None:
    domaine = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    print(f"Analyse du certificat de {domaine}:{port} ...")
    try:
        analyse = analyser_certificat(domaine, port)
    except OSError as erreur:
        print(f"Connexion impossible : {erreur}")
        return
    print(f"Émetteur       : {analyse.emetteur}")
    print(f"Début          : {analyse.date_debut:%Y-%m-%d}")
    print(f"Fin            : {analyse.date_fin:%Y-%m-%d}")
    print(f"Jours restants : {analyse.jours_restants()}")
    print(f"Expiré         : {'OUI' if analyse.est_expire() else 'non'}")
    print(f"Noms couverts  : {', '.join(analyse.noms)}")
    print(f"Nom correspond : {'oui' if analyse.nom_correspond(domaine) else 'NON'}")
    print(f"Chaîne valide  : {'oui' if analyse.chaine_valide else 'NON'}")
    if not analyse.chaine_valide:
        print(f"Raison         : {analyse.erreur_chaine}")


if __name__ == "__main__":
    main()