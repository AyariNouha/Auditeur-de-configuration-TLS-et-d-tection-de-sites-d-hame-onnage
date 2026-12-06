"""Analyse d'un certificat X.509 : émetteur, dates, noms et chaîne de confiance."""
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

import certifi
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


def _verifier_chaine(domaine: str, port: int, timeout: float):
    """Refait une connexion AVEC vérification complète.

    Retourne (True, "") si tout est valide, sinon (False, raison).
    """
    contexte = ssl.create_default_context(cafile=certifi.where())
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
                        timeout: float = 5.0) -> AnalyseCertificat:
    """Analyse le certificat d'un domaine.

    Les erreurs réseau (timeout, nom inconnu) sont propagées à l'appelant.
    """
    certificat = _lire_certificat(domaine, port, timeout)
    valide, erreur = _verifier_chaine(domaine, port, timeout)
    return AnalyseCertificat(
        emetteur=certificat.issuer.rfc4514_string(),
        date_debut=certificat.not_valid_before_utc,
        date_fin=certificat.not_valid_after_utc,
        noms=_noms_couverts(certificat),
        chaine_valide=valide,
        erreur_chaine=erreur,
    )