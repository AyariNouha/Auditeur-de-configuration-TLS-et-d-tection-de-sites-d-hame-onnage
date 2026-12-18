"""Serveurs TLS de test locaux (ports 8441 à 8445) pour le développement.

Scénarios :
- 8441 : Note A (100) — TLS 1.2/1.3, certificat valide, HSTS >= 180 jours
- 8442 : Note C (70)  — TLS 1.0/1.1 acceptés, sans HSTS
- 8443 : Note F (0)   — certificat expiré
- 8444 : Note F (0)   — mauvais nom de domaine dans le certificat
- 8445 : Note F (0)   — certificat auto-signé (chaîne invalide)

Usage :
    python serveur_test.py
"""
from datetime import datetime, timedelta, timezone
import ipaddress
import os
import selectors
import socket
import ssl
import tempfile
import threading
import time
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CHEMIN_CA_DEFAUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "ca_test.pem"
)


def _generer_cle_rsa():
    """Génère une clé privée RSA 2048 bits en mémoire."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _creer_ca(chemin_ca: str):
    """Crée une autorité de certification de test conforme Python 3.13+."""
    cle_ca = _generer_cle_rsa()
    sujet = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TLS-Audit Lab CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "TLS-Audit Test Root CA"),
    ])
    maintenant = datetime.now(timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(cle_ca.public_key())
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ca.public_key())

    cert_ca = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(cle_ca.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - timedelta(days=1))
        .not_valid_after(maintenant + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(aki, critical=False)
        .sign(cle_ca, hashes.SHA256())
    )

    os.makedirs(os.path.dirname(chemin_ca), exist_ok=True)
    with open(chemin_ca, "wb") as fichier:
        fichier.write(cert_ca.public_bytes(serialization.Encoding.PEM))
    return cert_ca, cle_ca


def _creer_certificat_serveur(
    cn: str,
    noms_san: list[str],
    cert_emetteur,
    cle_emetteur,
    debut: datetime,
    fin: datetime,
    auto_signe: bool = False,
):
    """Crée un certificat serveur (et sa clé) conforme aux exigences X.509 strictes."""
    cle = _generer_cle_rsa()
    sujet = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TLS-Audit Test Server"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    emetteur_nom = sujet if auto_signe else cert_emetteur.subject
    cle_signature = cle if auto_signe else cle_emetteur
    cert_autorite_pub = cle.public_key() if auto_signe else cert_emetteur.public_key()

    entrees_san: list[x509.GeneralName] = [x509.DNSName(nom) for nom in noms_san]
    if "localhost" in noms_san:
        entrees_san.append(x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")))
        entrees_san.append(x509.IPAddress(ipaddress.IPv6Address("::1")))

    ski = x509.SubjectKeyIdentifier.from_public_key(cle.public_key())
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(cert_autorite_pub)

    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(emetteur_nom)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(debut)
        .not_valid_after(fin)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(entrees_san), critical=False)
        .add_extension(ski, critical=False)
        .add_extension(aki, critical=False)
        .sign(cle_signature, hashes.SHA256())
    )
    return cert, cle


def _ecrire_paire_pem(dossier: str, nom: str, cert, cle) -> tuple[str, str]:
    """Écrit le certificat et sa clé dans un dossier temporaire."""
    chemin_cert = os.path.join(dossier, f"{nom}.pem")
    chemin_cle = os.path.join(dossier, f"{nom}.key")
    with open(chemin_cert, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(chemin_cle, "wb") as f:
        f.write(
            cle.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    return chemin_cert, chemin_cle


class _ServeurTLS:
    """Petit serveur HTTPS en boucle (IPv4 + IPv6 si disponible)."""

    def __init__(self, port: int, contexte: ssl.SSLContext, hsts: str = ""):
        self.contexte = contexte
        self.hsts = hsts
        self._arret = threading.Event()
        self._selector = selectors.DefaultSelector()
        self._sockets: list[socket.socket] = []

        sock_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock_v4.bind(("127.0.0.1", port))
        sock_v4.listen(16)
        sock_v4.setblocking(False)
        self.port = sock_v4.getsockname()[1]
        self._sockets.append(sock_v4)
        self._selector.register(sock_v4, selectors.EVENT_READ)

        try:
            sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock_v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock_v6.bind(("::1", self.port))
            sock_v6.listen(16)
            sock_v6.setblocking(False)
            self._sockets.append(sock_v6)
            self._selector.register(sock_v6, selectors.EVENT_READ)
        except OSError:
            pass

        self._thread = threading.Thread(target=self._boucle, daemon=True)

    def demarrer(self) -> None:
        self._thread.start()

    def arreter(self) -> None:
        self._arret.set()
        self._thread.join(timeout=2.0)
        self._selector.close()
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass

    def _boucle(self) -> None:
        while not self._arret.is_set():
            evenements = self._selector.select(timeout=0.2)
            for key, _ in evenements:
                try:
                    client, _ = key.fileobj.accept()
                except OSError:
                    continue
                try:
                    client.setblocking(True)
                    client.settimeout(2.0)
                    with self.contexte.wrap_socket(client, server_side=True) as tls:
                        tls.recv(2048)
                        entetes = [
                            "HTTP/1.1 200 OK",
                            "Content-Type: text/plain; charset=utf-8",
                            "Content-Length: 2",
                            "Connection: close",
                        ]
                        if self.hsts:
                            entetes.append(f"Strict-Transport-Security: {self.hsts}")
                        reponse = ("\r\n".join(entetes) + "\r\n\r\nOK").encode("ascii")
                        tls.sendall(reponse)
                except (ssl.SSLError, OSError):
                    pass
                finally:
                    try:
                        client.close()
                    except OSError:
                        pass


class ServeursTest:
    """Gestionnaire de contexte lançant les 5 serveurs TLS locaux (8441-8445)."""

    def __init__(self, chemin_ca: str = CHEMIN_CA_DEFAUT, port_base: int = 8441):
        self.chemin_ca = chemin_ca
        self.port_base = port_base
        self._dossier_temp: tempfile.TemporaryDirectory | None = None
        self._serveurs: list[_ServeurTLS] = []
        self.ports: dict[str, int] = {}

    def __enter__(self) -> "ServeursTest":
        self.demarrer()
        return self

    def __exit__(self, *_args) -> None:
        self.arreter()

    def demarrer(self) -> None:
        self._dossier_temp = tempfile.TemporaryDirectory(prefix="tls_audit_test_")
        cert_ca, cle_ca = _creer_ca(self.chemin_ca)
        maintenant = datetime.now(timezone.utc)

        scenarios = [
            ("A", 0, "localhost", ["localhost"], False,
             maintenant - timedelta(days=30), maintenant + timedelta(days=90),
             False, "max-age=31536000; includeSubDomains; preload"),
            ("C", 1, "localhost", ["localhost"], True,
             maintenant - timedelta(days=30), maintenant + timedelta(days=90),
             False, ""),
            ("F_expire", 2, "localhost", ["localhost"], False,
             maintenant - timedelta(days=90), maintenant - timedelta(days=10),
             False, ""),
            ("F_mauvais_nom", 3, "mauvais-domaine.test", ["mauvais-domaine.test"], False,
             maintenant - timedelta(days=30), maintenant + timedelta(days=90),
             False, ""),
            ("F_autosigne", 4, "localhost", ["localhost"], False,
             maintenant - timedelta(days=30), maintenant + timedelta(days=90),
             True, ""),
        ]

        for nom, decalage, cn, san, vieux_tls, debut, fin, autosigne, hsts in scenarios:
            cert, cle = _creer_certificat_serveur(
                cn=cn, noms_san=san, cert_emetteur=cert_ca,
                cle_emetteur=cle_ca, debut=debut, fin=fin, auto_signe=autosigne,
            )
            chemin_cert, chemin_cle = _ecrire_paire_pem(
                self._dossier_temp.name, nom, cert, cle
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                if vieux_tls:
                    ctx.set_ciphers("ALL:@SECLEVEL=0")
                    ctx.minimum_version = ssl.TLSVersion.TLSv1
                else:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=chemin_cert, keyfile=chemin_cle)
            port = 0 if self.port_base == 0 else self.port_base + decalage
            srv = _ServeurTLS(port=port, contexte=ctx, hsts=hsts)
            srv.demarrer()
            self._serveurs.append(srv)
            self.ports[nom] = srv.port

    def arreter(self) -> None:
        for srv in self._serveurs:
            srv.arreter()
        self._serveurs.clear()
        if self._dossier_temp is not None:
            self._dossier_temp.cleanup()
            self._dossier_temp = None


def main() -> None:
    print("Démarrage des 5 serveurs TLS de test sur 127.0.0.1 (8441-8445)...")
    with ServeursTest() as serveurs:
        print(f"CA de test générée : {serveurs.chemin_ca}")
        for nom, port in serveurs.ports.items():
            print(f"  - {nom:<14} -> localhost:{port}")
        print("Appuyez sur Ctrl+C pour arrêter.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nArrêt des serveurs de test.")


if __name__ == "__main__":
    main()
