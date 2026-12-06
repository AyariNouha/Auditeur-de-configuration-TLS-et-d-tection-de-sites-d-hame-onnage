"""Module notation (à compléter)."""
"""Calcul de la note de sécurité (A à F) d'un domaine."""
from tlsaudit.resultat import ResultatAudit

# Règles de notation : on part de 100 points et on retire des pénalités
SCORE_DEPART = 100
PENALITE_VERSION_OBSOLETE = 20     # TLS 1.0 ou 1.1 accepté
PENALITE_SUITE_FAIBLE = 20         # RC4, 3DES, NULL...
PENALITE_SANS_HSTS = 10
PENALITE_HSTS_COURT = 5            # HSTS présent mais moins de 180 jours
PENALITE_EXPIRATION_PROCHE = 5
JOURS_EXPIRATION_PROCHE = 15


class Notation:
    """Transforme les résultats d'un audit en une note de A à F."""

    def raisons_fatales(self, r: ResultatAudit) -> list:
        """Problèmes qui donnent directement la note F."""
        raisons = []
        c = r.certificat
        if c is None:
            return ["Certificat introuvable"]
        if c.est_expire():
            raisons.append("Certificat expiré")
        if not c.nom_correspond(r.domaine):
            raisons.append("Le nom du certificat ne correspond pas au domaine")
        if not c.est_expire() and c.nom_correspond(r.domaine) and not c.chaine_valide:
            raisons.append(f"Chaîne de confiance invalide ({c.erreur_chaine})")
        return raisons

    def penalites(self, r: ResultatAudit) -> list:
        """Liste des pénalités sous la forme (points, raison)."""
        liste = []
        versions = r.versions_acceptees
        if versions.get("1.0") is True or versions.get("1.1") is True:
            liste.append((PENALITE_VERSION_OBSOLETE, "TLS 1.0 ou 1.1 accepté"))
        if r.suites_faibles:
            liste.append((PENALITE_SUITE_FAIBLE,
                          "Suite faible acceptée : " + ", ".join(r.suites_faibles)))
        if r.hsts is None or not r.hsts.present:
            liste.append((PENALITE_SANS_HSTS, "HSTS absent"))
        elif not r.hsts.duree_suffisante():
            liste.append((PENALITE_HSTS_COURT, "HSTS trop court (moins de 180 jours)"))
        if r.certificat is not None:
            jours = r.certificat.jours_restants()
            if 0 <= jours < JOURS_EXPIRATION_PROCHE:
                liste.append((PENALITE_EXPIRATION_PROCHE,
                              f"Certificat expire dans {jours} jours"))
        return liste

    def calculer_note(self, r: ResultatAudit) -> int:
        """Retourne le score de 0 à 100 (0 si problème fatal ou injoignable)."""
        if r.erreur or self.raisons_fatales(r):
            return 0
        total = sum(points for points, _ in self.penalites(r))
        return max(0, SCORE_DEPART - total)

    def score_vers_lettre(self, score: int) -> str:
        """Convertit un score en lettre : 90 A, 75 B, 60 C, 40 D, sinon E."""
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "E"

    def noter(self, r: ResultatAudit) -> None:
        """Remplit les champs score, note et raisons de la fiche."""
        if r.erreur:
            r.score, r.note, r.raisons = 0, "N/A", [r.erreur]
            return
        fatales = self.raisons_fatales(r)
        if fatales:
            r.score, r.note, r.raisons = 0, "F", fatales
            return
        penalites = self.penalites(r)
        r.score = self.calculer_note(r)
        r.note = self.score_vers_lettre(r.score)
        r.raisons = [f"-{p} : {texte}" for p, texte in penalites] \
            or ["Aucun problème détecté"]