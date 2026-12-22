"""Connexion TLS : teste les versions de protocole acceptées par un serveur."""
import ssl
import warnings

from tlsaudit.securite import ouvrir_connexion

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
        with ouvrir_connexion(domaine, port, timeout=timeout) as sock:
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







# ---------------------------------------------------------------------------
# Étape 3 : suites de chiffrement faibles
# ---------------------------------------------------------------------------

# Nom affiché -> nom de la famille de suites dans OpenSSL
SUITES_FAIBLES = {
    "RC4": "RC4",
    "3DES": "3DES",
    "DES": "DES",
    "EXPORT": "EXPORT",
    "NULL": "eNULL",
}


def tester_suite(domaine: str, suite_openssl: str, port: int = 443,
                 timeout: float = 5.0):
    """Teste si le serveur accepte une famille de suites faibles.

    On propose UNIQUEMENT cette suite au serveur (TLS 1.2 et en dessous).
    Retourne True (accepté), False (refusé) ou None (impossible à tester
    depuis cette machine).
    """
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexte.check_hostname = False
    contexte.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                contexte.minimum_version = ssl.TLSVersion.TLSv1
            except (ssl.SSLError, ValueError):
                pass  # on garde le minimum par défaut de la machine
            contexte.maximum_version = ssl.TLSVersion.TLSv1_2
            contexte.set_ciphers(f"{suite_openssl}:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        return None  # cette machine ne connaît pas cette suite
    try:
        with ouvrir_connexion(domaine, port, timeout=timeout) as sock:
            with contexte.wrap_socket(sock, server_hostname=domaine):
                return True
    except ssl.SSLError as erreur:
        if "NO_PROTOCOLS_AVAILABLE" in str(erreur):
            return None
        return False
    except ConnectionResetError:
        return False


def tester_suites_faibles(domaine: str, port: int = 443) -> dict:
    """Teste chaque suite faible, par exemple {'RC4': False, '3DES': None}."""
    return {nom: tester_suite(domaine, code, port)
            for nom, code in SUITES_FAIBLES.items()}


def suites_faibles_acceptees(resultats: dict) -> list:
    """Retourne seulement les noms des suites faibles acceptées."""
    return [nom for nom, accepte in resultats.items() if accepte is True]