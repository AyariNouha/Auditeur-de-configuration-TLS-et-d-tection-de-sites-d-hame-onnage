"""Connexion TLS : teste les versions de protocole acceptées par un serveur."""
import socket
import ssl
import warnings

# Nom affiché -> version du module ssl
VERSIONS = {
    "1.0": ssl.TLSVersion.TLSv1,
    "1.1": ssl.TLSVersion.TLSv1_1,
    "1.2": ssl.TLSVersion.TLSv1_2,
    "1.3": ssl.TLSVersion.TLSv1_3,
}


def _creer_contexte(version: str):
    """Crée un client TLS qui n'accepte QUE la version demandée.

    La vérification du certificat est désactivée : ici on teste seulement
    si le serveur accepte le protocole, pas si son certificat est valide.
    Retourne None si cette machine ne sait pas parler cette version.
    """
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexte.check_hostname = False
    contexte.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            # Les vieilles versions exigent un niveau de sécurité abaissé
            contexte.set_ciphers("ALL:@SECLEVEL=0")
            contexte.minimum_version = VERSIONS[version]
            contexte.maximum_version = VERSIONS[version]
    except (ssl.SSLError, ValueError):
        return None
    return contexte


def tester_version(domaine: str, version: str, port: int = 443,
                   timeout: float = 5.0):
    """Teste si le serveur accepte une version de TLS.

    Retourne True (accepté), False (refusé) ou None (impossible à tester
    depuis cette machine). Les erreurs réseau (timeout, nom inconnu)
    sont propagées à l'appelant.
    """
    contexte = _creer_contexte(version)
    if contexte is None:
        return None
    try:
        with socket.create_connection((domaine, port), timeout=timeout) as sock:
            with contexte.wrap_socket(sock, server_hostname=domaine):
                return True
    except ssl.SSLError as erreur:
        if "NO_PROTOCOLS_AVAILABLE" in str(erreur):
            return None
        return False
    except ConnectionResetError:
        return False


def tester_toutes_versions(domaine: str, port: int = 443) -> dict:
    """Teste les 4 versions et retourne par exemple {'1.0': False, '1.3': True}."""
    return {nom: tester_version(domaine, nom, port) for nom in VERSIONS}