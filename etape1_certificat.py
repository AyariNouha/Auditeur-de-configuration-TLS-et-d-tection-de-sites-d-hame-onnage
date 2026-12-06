"""Étape 1 : se connecter à un site en TLS et afficher son certificat.

Utilisation :  python etape1_certificat.py example.com
"""
import socket
import ssl
import sys

import certifi
from cryptography import x509


def recuperer_certificat(domaine: str, port: int = 443, timeout: float = 5.0):
    """Ouvre une connexion TLS et retourne le certificat du serveur."""
    contexte = ssl.create_default_context(cafile=certifi.where())
    with socket.create_connection((domaine, port), timeout=timeout) as sock:
        with contexte.wrap_socket(sock, server_hostname=domaine) as tls:
            print(f"Version TLS négociée : {tls.version()}")
            print(f"Suite de chiffrement : {tls.cipher()[0]}")
            certificat_brut = tls.getpeercert(binary_form=True)
    return x509.load_der_x509_certificate(certificat_brut)


def noms_couverts(certificat) -> list:
    """Retourne la liste des noms de domaine couverts par le certificat."""
    try:
        extension = certificat.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        return extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []


def afficher_certificat(certificat) -> None:
    """Affiche les informations principales du certificat."""
    print(f"Émetteur   : {certificat.issuer.rfc4514_string()}")
    print(f"Sujet      : {certificat.subject.rfc4514_string()}")
    print(f"Début      : {certificat.not_valid_before_utc}")
    print(f"Fin        : {certificat.not_valid_after_utc}")
    print(f"Noms       : {', '.join(noms_couverts(certificat))}")


def main() -> None:
    domaine = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(f"Connexion à {domaine}:443 ...")
    try:
        certificat = recuperer_certificat(domaine)
    except ssl.SSLCertVerificationError as erreur:
        print(f"Certificat refusé : {erreur.verify_message}")
        return
    except (socket.timeout, OSError) as erreur:
        print(f"Connexion impossible : {erreur}")
        return
    afficher_certificat(certificat)


if __name__ == "__main__":
    main()
