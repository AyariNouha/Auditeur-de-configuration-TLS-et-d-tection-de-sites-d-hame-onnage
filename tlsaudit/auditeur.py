"""Auditeur : coordonne tous les tests pour un ou plusieurs domaines."""
import re
import time
from typing import Callable, Optional

from tlsaudit.certificat import analyser_certificat, verifier_hsts
from tlsaudit.connexion import (suites_faibles_acceptees,
                                tester_suites_faibles, tester_toutes_versions)
from tlsaudit.ia import DetecteurPhishing
from tlsaudit.notation import Notation
from tlsaudit.resultat import ResultatAudit
from tlsaudit.securite import CibleBloqueeError, valider_cible

# Un nom de domaine : étiquettes de 1 à 63 caractères (lettres, chiffres, tirets)
ETIQUETTE = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
MOTIF_DOMAINE = re.compile(rf"^({ETIQUETTE}\.)+{ETIQUETTE}$")


def valider_domaine(texte: str) -> Optional[str]:
    """Retourne le domaine nettoyé (en minuscules), ou None s'il est invalide."""
    domaine = texte.strip().lower().rstrip(".")
    if domaine == "localhost":
        return domaine
    if len(domaine) > 253 or not MOTIF_DOMAINE.match(domaine):
        return None
    return domaine


class Auditeur:
    """Chef d'orchestre : appelle les tests dans l'ordre et calcule la note."""

    def __init__(self, port: int = 443, delai: float = 1.0,
                 ca_file: Optional[str] = None,
                 detecteur_phishing: Optional[DetecteurPhishing] = None,
                 lever_si_bloquee: bool = False):
        self.port = port
        self.delai = delai          # pause entre deux domaines (limitation du débit)
        self.ca_file = ca_file
        self.lever_si_bloquee = lever_si_bloquee
        self.notation = Notation()
        self.detecteur_phishing = (
            detecteur_phishing if detecteur_phishing is not None else DetecteurPhishing()
        )

    def lire_domaines(self, fichier: str):
        """Lit un fichier (un domaine par ligne).

        Retourne (domaines valides, lignes ignorées). Les lignes vides et
        les commentaires (#) sont sautés, les doublons supprimés.
        """
        valides, ignorees = [], []
        with open(fichier, encoding="utf-8") as source:
            for ligne in source:
                ligne = ligne.strip()
                if not ligne or ligne.startswith("#"):
                    continue
                domaine = valider_domaine(ligne)
                if domaine is None:
                    ignorees.append(ligne)
                elif domaine not in valides:
                    valides.append(domaine)
        return valides, ignorees

    @staticmethod
    def _essayer(resultat: ResultatAudit, nom_test: str, fonction, *arguments):
        """Lance un test. S'il échoue, note l'avertissement et continue."""
        try:
            return fonction(*arguments)
        except CibleBloqueeError:
            raise
        except OSError as erreur:
            resultat.avertissements.append(f"{nom_test} impossible : {erreur}")
            return None
        except Exception as erreur:
            resultat.avertissements.append(f"{nom_test} illisible : {erreur}")
            return None

    def auditer_domaine(self, domaine: str) -> ResultatAudit:
        """Audite un domaine. Une erreur ne doit jamais arrêter le programme."""
        resultat = ResultatAudit(domaine=domaine, port=self.port)
        try:
            domaine = valider_cible(domaine, port=self.port, ca_file=self.ca_file)
            resultat.domaine = domaine
            resultat.versions_acceptees = tester_toutes_versions(domaine, self.port)
        except CibleBloqueeError as erreur:
            if self.lever_si_bloquee:
                raise
            resultat.erreur = str(erreur)
            self.notation.noter(resultat)
            return resultat
        except OSError as erreur:       # domaine injoignable : inutile d'insister
            resultat.erreur = f"Connexion impossible : {erreur}"
            self.notation.noter(resultat)
            return resultat
        suites = self._essayer(resultat, "Suites de chiffrement",
                               tester_suites_faibles, domaine, self.port)
        if suites is not None:
            resultat.suites_testees = suites
            resultat.suites_faibles = suites_faibles_acceptees(suites)
        resultat.certificat = self._essayer(
            resultat, "Certificat", analyser_certificat,
            domaine, self.port, 5.0, self.ca_file)
        resultat.hsts = self._essayer(
            resultat, "HSTS", verifier_hsts,
            domaine, self.port, 5.0, self.ca_file)
        self.notation.noter(resultat)
        # Indice statistique uniquement : ne modifie jamais la note A-F
        resultat.score_phishing = self.detecteur_phishing.predire(
            resultat.certificat, domaine
        )
        return resultat

    def lancer_audit(self, domaines: list,
                     rappel: Optional[Callable] = None) -> list:
        """Audite tous les domaines, avec une pause entre chacun."""
        resultats = []
        for numero, domaine in enumerate(domaines):
            if numero > 0:
                time.sleep(self.delai)
            resultat = self.auditer_domaine(domaine)
            resultats.append(resultat)
            if rappel is not None:
                rappel(resultat)
        return resultats