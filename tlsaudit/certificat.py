"""Analyse d'un certificat X.509 : émetteur, dates, noms et chaîne de confiance."""
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
import certifi
import requests
from cryptography import x509


@dataclass
class AnalyseCertificat:
    """Informations utiles sur le certificat d'un serveur."""
    emetteur: str
    date_debut: datetime
    date_fin: datetime
    noms: list = field(default_factory=list)
    chaine_valide: bool = False
    erreur_chaine: str = ""

    def est_expire(self) -> bool:
        """True si la date de fin est dépassée."""
        return datetime.now(timezone.utc) > self.date_fin

    def jours_restants(self) -> int:
        """Nombre de jours avant l'expiration (négatif si déjà expiré)."""
        return (self.date_fin - datetime.now(timezone.utc)).days

    def nom_correspond(self, domaine: str) -> bool:
        """True si le domaine testé est couvert par un nom du certificat."""
        domaine = domaine.lower()
        for nom in self.noms:
            nom = nom.lower()
            if nom == domaine:
                return True
            # Joker : *.example.com couvre www.example.com mais pas a.b.example.com
            if nom.startswith("*.") and "." in domaine:
                if domaine.split(".", 1)[1] == nom[2:]:
                    return True
        return False


def _lire_certificat(domaine: str, port: int, timeout: float):
    """Récupère le certificat SANS le vérifier.

    Ainsi on peut lire même un certificat expiré ou auto-signé.
    """
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexte.check_hostname = False
    contexte.verify_mode = ssl.CERT_NONE
    with socket.create_connection((domaine, port), timeout=timeout) as sock:
        with contexte.wrap_socket(sock, server_hostname=domaine) as tls:
            brut = tls.getpeercert(binary_form=True)
    return x509.load_der_x509_certificate(brut)


def _verifier_chaine(domaine: str, port: int, timeout: float,
                     cafile: Optional[str] = None):
    """Refait une connexion AVEC vérification complète.

    Retourne (True, "") si tout est valide, sinon (False, raison).
    """
    contexte = ssl.create_default_context(cafile=cafile or certifi.where())
    try:
        with socket.create_connection((domaine, port), timeout=timeout) as sock:
            with contexte.wrap_socket(sock, server_hostname=domaine):
                return True, ""
    except ssl.SSLCertVerificationError as erreur:
        return False, erreur.verify_message


def _noms_couverts(certificat) -> list:
    """Liste des noms de domaine du certificat (extension SAN)."""
    try:
        extension = certificat.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        return extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []


def analyser_certificat(domaine: str, port: int = 443,
                        timeout: float = 5.0,
                        cafile: Optional[str] = None) -> AnalyseCertificat:
    """Analyse le certificat d'un domaine.

    Les erreurs réseau (timeout, nom inconnu) sont propagées à l'appelant.
    """
    certificat = _lire_certificat(domaine, port, timeout)
    valide, erreur = _verifier_chaine(domaine, port, timeout, cafile=cafile)
    return AnalyseCertificat(
        emetteur=certificat.issuer.rfc4514_string(),
        date_debut=certificat.not_valid_before_utc,
        date_fin=certificat.not_valid_after_utc,
        noms=_noms_couverts(certificat),
        chaine_valide=valide,
        erreur_chaine=erreur,
    )


# ---------------------------------------------------------------------------
# Étape 5 : en-tête HSTS (Strict-Transport-Security)
# ---------------------------------------------------------------------------

# Durée minimale conseillée : 180 jours, en secondes
DUREE_MINIMALE = 15552000


@dataclass
class VerificationHSTS:
    """Résultat de la vérification de l'en-tête HSTS."""
    present: bool = False
    duree: int = 0                      # max-age, en secondes
    include_sous_domaines: bool = False
    preload: bool = False
    erreur: str = ""

    def duree_suffisante(self, minimum: int = DUREE_MINIMALE) -> bool:
        """True si HSTS est actif avec une durée d'au moins `minimum` secondes."""
        return self.present and self.duree >= minimum


def lire_hsts(valeur: str) -> VerificationHSTS:
    """Analyse la valeur de l'en-tête, par exemple 'max-age=31536000; preload'."""
    resultat = VerificationHSTS()
    if not valeur:
        return resultat
    for morceau in valeur.split(";"):
        morceau = morceau.strip().lower()
        if morceau.startswith("max-age="):
            nombre = morceau[len("max-age="):].strip('"')
            if nombre.isdigit():
                resultat.duree = int(nombre)
        elif morceau == "includesubdomains":
            resultat.include_sous_domaines = True
        elif morceau == "preload":
            resultat.preload = True
    resultat.present = resultat.duree > 0
    return resultat


def verifier_hsts(domaine: str, port: int = 443,
                  timeout: float = 5.0,
                  cafile: Optional[str] = None) -> VerificationHSTS:
    """Fait une requête HTTPS et lit l'en-tête Strict-Transport-Security.

    Si le certificat est invalide, les navigateurs ignorent HSTS : on
    retourne alors "absent" avec la raison dans `erreur`.
    Les autres erreurs réseau sont propagées à l'appelant.
    """
    url = f"https://{domaine}/" if port == 443 else f"https://{domaine}:{port}/"
    entetes = {"User-Agent": "TLS-Audit/1.0 (projet etudiant)"}
    try:
        reponse = requests.get(url, headers=entetes, timeout=timeout,
                               allow_redirects=False, stream=True,
                               verify=cafile or certifi.where())
    except requests.exceptions.SSLError:
        return VerificationHSTS(erreur="certificat invalide : HSTS ignoré")
    try:
        return lire_hsts(reponse.headers.get("Strict-Transport-Security", ""))
    finally:
        reponse.close()