"""Couche réseau sécurisée (anti-SSRF et anti-DNS-rebinding) pour TLS-Audit.

Règles :
- Le mode PRODUCTION est actif par défaut.
- Le mode développement n'est activé que si TLS_AUDIT_MODE=dev.
- En production : seuls les noms de domaine publics et le port 443 sont autorisés ;
  localhost, IP littérales, noms sans point, suffixes réservés et toute IP non
  globalement routable sont bloqués.
- Chaque connexion TLS se connecte directement à l'adresse IP validée (pinning)
  tout en conservant le nom d'hôte pour SNI et la vérification du certificat.
"""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
import ipaddress
import os
import re
import socket
from typing import Optional

# Un nom de domaine : étiquettes de 1 à 63 caractères (lettres, chiffres, tirets)
_ETIQUETTE = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_MOTIF_DOMAINE = re.compile(rf"^({_ETIQUETTE}\.)+{_ETIQUETTE}$")

SUFFIXES_INTERDITS = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
)

_RESEAU_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="tlsaudit-dns")


class CibleBloqueeError(OSError):
    """Erreur levée lorsqu'une cible réseau est refusée par la politique de sécurité."""


@dataclass(frozen=True)
class CibleValidee:
    """Résultat de la validation et de la résolution DNS d'une cible."""
    domaine: str
    port: int
    famille: int
    ip: str


def est_mode_dev() -> bool:
    """Retourne True uniquement si TLS_AUDIT_MODE vaut 'dev'."""
    return os.environ.get("TLS_AUDIT_MODE", "").strip().lower() == "dev"


def est_ip_litterale(texte: str) -> bool:
    """True si la chaîne représente une adresse IPv4 ou IPv6 littérale."""
    nettoye = texte.strip("[]")
    try:
        ipaddress.ip_address(nettoye)
        return True
    except ValueError:
        return False


def ip_est_publiquement_routable(texte_ip: str) -> bool:
    """Vérifie strictement qu'une adresse IP est globalement routable.

    Rejette : loopback, privé, link-local (dont 169.254.169.254), CGNAT 100.64/10,
    multicast, réservé, non spécifié, et adresses IPv4 encapsulées en IPv6.
    """
    try:
        ip = ipaddress.ip_address(texte_ip.split("%", 1)[0])
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if not ip.is_global:
        return False
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _RESEAU_CGNAT:
        return False
    return True


def valider_cible(
    domaine: str,
    port: int = 443,
    ca_file: Optional[str] = None,
    mode_dev: Optional[bool] = None,
) -> str:
    """Valide une cible avant toute résolution DNS et retourne le nom normalisé."""
    dev = est_mode_dev() if mode_dev is None else mode_dev
    hote = (domaine or "").strip().lower().rstrip(".")

    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise CibleBloqueeError(f"Port invalide : {port}")

    if not dev:
        if port != 443:
            raise CibleBloqueeError(
                "Port interdit en production : seul le port 443 est autorisé."
            )
        if ca_file is not None:
            raise CibleBloqueeError(
                "L'option --ca est réservée au mode développement (TLS_AUDIT_MODE=dev)."
            )

    if not hote or len(hote) > 253:
        raise CibleBloqueeError("Nom de domaine invalide ou vide.")

    if hote == "localhost":
        if dev:
            return hote
        raise CibleBloqueeError("Cible bloquée : localhost est interdit en production.")

    if est_ip_litterale(hote):
        raise CibleBloqueeError(
            "Cible bloquée : les adresses IP littérales sont interdites."
        )

    if "." not in hote:
        raise CibleBloqueeError(
            "Cible bloquée : le nom de domaine doit contenir au moins un point."
        )

    for suffixe in SUFFIXES_INTERDITS:
        if hote.endswith(suffixe):
            raise CibleBloqueeError(
                f"Cible bloquée : le suffixe réservé « {suffixe} » est interdit."
            )

    if not _MOTIF_DOMAINE.match(hote):
        raise CibleBloqueeError(f"Nom de domaine invalide : « {hote} ».")

    return hote


def _resoudre_avec_timeout(hote: str, port: int, timeout: float) -> list:
    """Exécute socket.getaddrinfo (A + AAAA) avec un délai maximal strict."""
    # Appel direct si getaddrinfo est un mock/rapide via thread avec timeout borné
    futur = _DNS_EXECUTOR.submit(
        socket.getaddrinfo,
        hote,
        port,
        socket.AF_UNSPEC,
        socket.SOCK_STREAM,
    )
    try:
        return futur.result(timeout=timeout)
    except FuturesTimeoutError as err:
        raise OSError(f"Délai de résolution DNS dépassé pour {hote}") from err


def resoudre_et_valider(
    domaine: str,
    port: int = 443,
    timeout: float = 5.0,
    ca_file: Optional[str] = None,
    mode_dev: Optional[bool] = None,
) -> CibleValidee:
    """Valide la cible, résout A/AAAA et vérifie TOUTES les adresses retournées."""
    dev = est_mode_dev() if mode_dev is None else mode_dev
    hote = valider_cible(domaine, port=port, ca_file=ca_file, mode_dev=dev)

    infos = _resoudre_avec_timeout(hote, port, timeout=timeout)
    if not infos:
        raise OSError(f"Aucune adresse IP résolue pour {hote}")

    candidats: list[tuple[int, str]] = []
    for famille, _, _, _, sockaddr in infos:
        if famille not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = sockaddr[0]
        if not dev and not ip_est_publiquement_routable(ip_str):
            raise CibleBloqueeError(
                f"Cible bloquée : adresse IP non publique détectée ({ip_str})."
            )
        paire = (famille, ip_str)
        if paire not in candidats:
            candidats.append(paire)

    if not candidats:
        raise OSError(f"Aucune adresse IP exploitable pour {hote}")

    famille_choisie, ip_choisie = candidats[0]
    return CibleValidee(domaine=hote, port=port, famille=famille_choisie, ip=ip_choisie)


def ouvrir_connexion(
    domaine: str,
    port: int = 443,
    timeout: float = 5.0,
    ca_file: Optional[str] = None,
    mode_dev: Optional[bool] = None,
) -> socket.socket:
    """Ouvre un socket TCP connecté à une IP validée (pinning anti-DNS-rebinding)."""
    cible = resoudre_et_valider(
        domaine, port=port, timeout=timeout, ca_file=ca_file, mode_dev=mode_dev
    )
    sock = socket.socket(cible.famille, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((cible.ip, cible.port))
        return sock
    except Exception:
        sock.close()
        raise
