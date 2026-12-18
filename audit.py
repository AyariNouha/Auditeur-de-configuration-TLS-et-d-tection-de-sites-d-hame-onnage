"""TLS-Audit : auditeur de configuration TLS (ligne de commande).

Exemples :
    python audit.py --domain example.com
    python audit.py --input domaines.txt
"""
import argparse
import os
import sys

from tlsaudit.affichage import afficher_resultat, afficher_tableau
from tlsaudit.auditeur import Auditeur, valider_domaine
from tlsaudit.rapport import Rapport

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
    parseur.add_argument("--output", "-o",
                         help="nom de base des rapports (sans extension)")
    parseur.add_argument("--format", choices=["csv", "html", "both"],
                         default="both",
                         help="format des rapports générés (défaut : both)")
    parseur.add_argument("--ca",
                         help="fichier CA PEM pour les tests locaux (mode dev uniquement)")
    arguments = parseur.parse_args()
    if arguments.delay < 0:
        parseur.error("--delay doit être positif")
    return arguments


def _nettoyer_nom_sortie(nom: str) -> str:
    """Retire l'extension .csv ou .html éventuelle d'un chemin de sortie."""
    racine, extension = os.path.splitext(nom)
    if extension.lower() in (".csv", ".html"):
        return racine
    return nom


def main() -> int:
    arguments = lire_arguments()
    mode_dev = os.environ.get("TLS_AUDIT_MODE") == "dev"
    if arguments.ca and not mode_dev:
        print("Erreur : l'option --ca est réservée au mode développement "
              "(TLS_AUDIT_MODE=dev).", file=sys.stderr)
        return 2
    print(AVERTISSEMENT)
    auditeur = Auditeur(port=arguments.port, delai=arguments.delay,
                        ca_file=arguments.ca)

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

    if arguments.output:
        base = _nettoyer_nom_sortie(arguments.output)
        rapport = Rapport()
        try:
            if arguments.format in ("csv", "both"):
                chemin_csv = f"{base}.csv"
                rapport.generer_csv(resultats, chemin_csv)
                print(f"Rapport CSV écrit : {chemin_csv}")
            if arguments.format in ("html", "both"):
                chemin_html = f"{base}.html"
                rapport.generer_html(resultats, chemin_html)
                print(f"Rapport HTML écrit : {chemin_html}")
        except OSError as erreur:
            print(f"Erreur : écriture du rapport impossible ({erreur}).",
                  file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())