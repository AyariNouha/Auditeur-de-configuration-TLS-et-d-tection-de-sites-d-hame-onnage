"""Détection IA du risque d'hameçonnage à partir des caractéristiques TLS/domaine.

Avertissement : le score produit est un indice de risque statistique, jamais une
preuve d'hameçonnage. Il ne modifie jamais la note de sécurité TLS (A à F).
"""
from datetime import datetime, timezone
import json
import os
import re
from typing import Optional

import tldextract

from tlsaudit.certificat import AnalyseCertificat

CHEMIN_MODELE_DEFAUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "models",
    "phishing_gb.joblib",
)
CHEMIN_METRIQUES_DEFAUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "models",
    "metriques.json",
)
SEUIL_RISQUE_MOYEN_DEFAUT = 0.4498
SEUIL_RISQUE_ELEVE_DEFAUT = 0.6297


def niveau_risque_score(
    score: Optional[float],
    seuil_moyen: float = SEUIL_RISQUE_MOYEN_DEFAUT,
    seuil_eleve: float = SEUIL_RISQUE_ELEVE_DEFAUT,
) -> Optional[str]:
    """Classe un score dans 'faible', 'moyen' ou 'eleve' sans recharger le modèle."""
    if score is None:
        return None
    if score >= seuil_eleve:
        return "eleve"
    if score >= seuil_moyen:
        return "moyen"
    return "faible"

# Variables d'entraînement (calculées sur le domaine enregistrable pour éviter
# l'artefact de construction des listes : Tranco ne liste que le domaine racine).
NOMS_CARACTERISTIQUES = [
    "age_certificat_jours",
    "duree_validite_jours",
    "est_ca_gratuit",
    "nb_san",
    "est_wildcard",
    "longueur_domaine",
    "nb_tirets",
    "ratio_chiffres",
    "contient_mot_suspect",
    "chaine_valide",
]

_MOTS_SUSPECTS = {
    "login", "signin", "secure", "verify", "account", "update", "confirm",
    "banking", "wallet", "paypal", "apple", "amazon", "microsoft", "support",
    "auth", "security", "webmail", "recover", "unlock", "password", "service",
    "validation", "client", "espace", "banque",
}

_CA_GRATUITES = (
    "let's encrypt",
    "letsencrypt",
    "zerossl",
    "buypass",
    "cpanel",
    "google trust services",
)

# Extracteurs PSL hors-ligne (snapshot embarqué dans tldextract, aucun appel réseau)
_EXT_PRIVE = tldextract.TLDExtract(
    include_psl_private_domains=True,
    suffix_list_urls=(),
    cache_dir=None,
)
_EXT_ICANN = tldextract.TLDExtract(
    include_psl_private_domains=False,
    suffix_list_urls=(),
    cache_dir=None,
)


def est_plateforme_partagee(domaine: str) -> bool:
    """True si le domaine relève d'un suffixe privé de la Public Suffix List.

    Permet d'identifier les plateformes mutualisées (github.io, blogspot.com,
    r2.dev, firebaseapp.com, etc.) sans liste écrite à la main.
    """
    dom = domaine.strip().lower().rstrip(".")
    if not dom:
        return False
    res_prive = _EXT_PRIVE(dom)
    res_icann = _EXT_ICANN(dom)
    return bool(
        res_prive.suffix
        and res_icann.suffix
        and res_prive.suffix != res_icann.suffix
    )


def domaine_enregistrable(domaine: str) -> str:
    """Retourne le domaine enregistrable (eTLD+1) selon la Public Suffix List."""
    dom = domaine.strip().lower().rstrip(".")
    if not dom:
        return ""
    res_prive = _EXT_PRIVE(dom)
    if res_prive.top_domain_under_public_suffix:
        return res_prive.top_domain_under_public_suffix
    res_icann = _EXT_ICANN(dom)
    if res_icann.top_domain_under_public_suffix:
        return res_icann.top_domain_under_public_suffix
    return dom


def profondeur_sous_domaine(domaine: str) -> int:
    """Nombre d'étiquettes de sous-domaine au-dessus du domaine enregistrable."""
    dom = domaine.strip().lower().rstrip(".")
    if not dom:
        return 0
    res = _EXT_PRIVE(dom)
    if not res.subdomain:
        return 0
    return len([e for e in res.subdomain.split(".") if e])


def _contient_mot_suspect(domaine: str) -> bool:
    """Vérifie la présence de mots-clés sensibles dans les étiquettes du domaine."""
    sous_etiquettes = re.split(r"[.-]", domaine.lower())
    for jeton in sous_etiquettes:
        if jeton in _MOTS_SUSPECTS:
            return True
        for mot in _MOTS_SUSPECTS:
            if len(mot) >= 5 and mot in jeton:
                return True
    return False


class DetecteurPhishing:
    """Prédit un indice de risque d'hameçonnage [0, 1] via un modèle scikit-learn."""

    def __init__(
        self,
        chemin_modele: str = CHEMIN_MODELE_DEFAUT,
        chemin_metriques: str = CHEMIN_METRIQUES_DEFAUT,
    ):
        self.chemin_modele = chemin_modele
        self.modele = self._charger_modele(chemin_modele)
        self.seuil_moyen, self.seuil_eleve = self._charger_seuils(chemin_metriques)

    @staticmethod
    def _charger_seuils(chemin_metriques: str) -> tuple[float, float]:
        """Charge les seuils de risque choisis sur validation, ou utilise les défauts."""
        if not chemin_metriques or not os.path.isfile(chemin_metriques):
            return SEUIL_RISQUE_MOYEN_DEFAUT, SEUIL_RISQUE_ELEVE_DEFAUT
        try:
            with open(chemin_metriques, encoding="utf-8") as f:
                data = json.load(f)
            seuils = data.get("seuils_risque", {})
            moyen = float(seuils.get("moyen", SEUIL_RISQUE_MOYEN_DEFAUT))
            eleve = float(seuils.get("eleve", SEUIL_RISQUE_ELEVE_DEFAUT))
            return moyen, eleve
        except Exception:
            return SEUIL_RISQUE_MOYEN_DEFAUT, SEUIL_RISQUE_ELEVE_DEFAUT

    @staticmethod
    def _charger_modele(chemin_modele: str):
        """Charge le modèle joblib une seule fois, ou retourne None s'il est absent."""
        if not chemin_modele or not os.path.isfile(chemin_modele):
            return None
        try:
            import joblib
            return joblib.load(chemin_modele)
        except Exception:
            return None

    @staticmethod
    def extraire_caracteristiques(cert: AnalyseCertificat, domaine: str) -> list[float]:
        """Extrait les 10 variables numériques (lexicales sur le domaine enregistrable)."""
        maintenant = datetime.now(timezone.utc)
        dom_reg = domaine_enregistrable(domaine)
        debut = cert.date_debut
        fin = cert.date_fin
        if debut.tzinfo is None:
            debut = debut.replace(tzinfo=timezone.utc)
        if fin.tzinfo is None:
            fin = fin.replace(tzinfo=timezone.utc)

        age_jours = max(0, (maintenant - debut).days)
        duree_validite = max(0, (fin - debut).days)
        emetteur_min = cert.emetteur.lower()
        ca_gratuit = 1.0 if any(ca in emetteur_min for ca in _CA_GRATUITES) else 0.0
        nb_san = float(len(cert.noms))
        wildcard = 1.0 if any(n.startswith("*.") for n in cert.noms) else 0.0
        longueur = float(len(dom_reg))
        nb_tirets = float(dom_reg.count("-"))
        ratio_chiffres = round(
            sum(1 for c in dom_reg if c.isdigit()) / max(len(dom_reg), 1), 4
        )
        mot_suspect = 1.0 if _contient_mot_suspect(dom_reg) else 0.0
        chaine_valide = 1.0 if cert.chaine_valide else 0.0

        return [
            float(age_jours),
            float(duree_validite),
            ca_gratuit,
            nb_san,
            wildcard,
            longueur,
            nb_tirets,
            ratio_chiffres,
            mot_suspect,
            chaine_valide,
        ]

    def predire(self, cert: Optional[AnalyseCertificat], domaine: str) -> Optional[float]:
        """Retourne une probabilité dans [0, 1], ou None si modèle/cert absent ou plateforme partagée."""
        if self.modele is None or cert is None:
            return None
        if est_plateforme_partagee(domaine):
            return None
        vecteur = self.extraire_caracteristiques(cert, domaine)
        proba = float(self.modele.predict_proba([vecteur])[0][1])
        return max(0.0, min(1.0, round(proba, 4)))

    def niveau_risque(self, score: Optional[float]) -> Optional[str]:
        """Classe un score en 'faible', 'moyen' ou 'eleve' (seuils de validation)."""
        if score is None:
            return None
        if score >= self.seuil_eleve:
            return "eleve"
        if score >= self.seuil_moyen:
            return "moyen"
        return "faible"
