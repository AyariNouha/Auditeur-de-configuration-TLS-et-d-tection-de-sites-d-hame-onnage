"""TLS-Audit : auditeur de configuration TLS (ligne de commande).

Exemples :
    python audit.py --domain example.com
    python audit.py --input domaines.txt
"""
import argparse
import sys

from tlsaudit.affichage import afficher_resultat, afficher_tableau
from tlsaudit.auditeur import Auditeur, valider_domaine

AVERTISSEMENT = """\
==============================================================
  TLS-Audit : à utiliser de façon responsable
  Testez uniquement des domaines dont vous êtes propriétaire
  ou pour lesquels vous avez une autorisation.
  Lecture passive uniquement : aucune attaque n'est réalisée.
==============================================================
"""


def lire_arguments() -> argparse.Namespace:
    """Définit et lit les options de la ligne de commande."""
    parseur = argparse.ArgumentParser(
        description="Audite la configuration TLS de domaines et leur donne "
                    "une note de A à F.")
    groupe = parseur.add_mutually_exclusive_group(required=True)
    groupe.add_argument("--domain", "-d", help="un domaine à auditer")
    groupe.add_argument("--input", "-i",
                        help="fichier texte contenant un domaine par ligne")
    parseur.add_argument("--port", type=int, default=443,
                         help="port TLS à tester (défaut : 443)")
    parseur.add_argument("--delay", type=float, default=1.0,
                         help="pause en secondes entre deux domaines (défaut : 1)")
    parseur.add_argument("--details", action="store_true",
                         help="affiche le détail de chaque domaine d'une liste")
    arguments = parseur.parse_args()
    if arguments.delay < 0:
        parseur.error("--delay doit être positif")
    return arguments


def main() -> int:
    arguments = lire_arguments()
    print(AVERTISSEMENT)
    auditeur = Auditeur(port=arguments.port, delai=arguments.delay)

    if arguments.domain:
        domaine = valider_domaine(arguments.domain)
        if domaine is None:
            print(f"Erreur : « {arguments.domain} » n'est pas un nom de "
                  f"domaine valide.", file=sys.stderr)
            return 2
        domaines = [domaine]
    else:
        try:
            domaines, ignorees = auditeur.lire_domaines(arguments.input)
        except OSError as erreur:
            print(f"Erreur : lecture de {arguments.input} impossible ({erreur}).",
                  file=sys.stderr)
            return 2
        for ligne in ignorees:
            print(f"Ligne ignorée (domaine invalide) : {ligne}")
        if not domaines:
            print("Erreur : aucun domaine valide dans le fichier.", file=sys.stderr)
            return 2

    print(f"Audit de {len(domaines)} domaine(s) en cours ...")
    resultats = auditeur.lancer_audit(
        domaines, rappel=lambda r: print(f"  {r.domaine} : note {r.note}"))
    print()
    if len(resultats) == 1 or arguments.details:
        for resultat in resultats:
            afficher_resultat(resultat, arguments.port)
    else:
        afficher_tableau(resultats)
    return 0


if __name__ == "__main__":
    sys.exit(main())