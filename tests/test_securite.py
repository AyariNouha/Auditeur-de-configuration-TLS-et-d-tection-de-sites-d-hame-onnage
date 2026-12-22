"""Tests unitaires de la couche réseau anti-SSRF et des serveurs locaux."""
import socket
import time

import pytest

from serveur_test import ServeursTest
from tlsaudit.auditeur import Auditeur
from tlsaudit.certificat import verifier_hsts
from tlsaudit.securite import (
    CibleBloqueeError,
    ip_est_publiquement_routable,
    ouvrir_connexion,
    resoudre_et_valider,
    valider_cible,
)


@pytest.mark.parametrize("ip, attendu", [
    ("127.0.0.1", False),
    ("127.255.255.254", False),
    ("10.0.0.1", False),
    ("172.16.0.1", False),
    ("192.168.1.1", False),
    ("169.254.169.254", False),  # métadonnées cloud AWS/GCP/Azure
    ("100.64.0.1", False),       # CGNAT RFC 6598
    ("0.0.0.0", False),
    ("224.0.0.1", False),        # multicast
    ("240.0.0.1", False),        # réservé
    ("::1", False),              # loopback IPv6
    ("fe80::1", False),          # link-local IPv6
    ("fc00::1", False),          # ULA privée IPv6
    ("ff02::1", False),          # multicast IPv6
    ("::ffff:127.0.0.1", False),
    ("::ffff:169.254.169.254", False),
    ("::ffff:10.0.0.1", False),
    ("93.184.216.34", True),
    ("2606:4700:4700::1111", True),
])
def test_ip_est_publiquement_routable(ip, attendu):
    assert ip_est_publiquement_routable(ip) is attendu


@pytest.mark.parametrize("domaine", [
    "localhost",
    "127.0.0.1",
    "169.254.169.254",
    "[::1]",
    "intranet",
    "api.localhost",
    "imprimante.local",
    "service.internal",
    "nas.lan",
    "router.home.arpa",
])
def test_valider_cible_refuse_cibles_locales_en_production(domaine, monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    with pytest.raises(CibleBloqueeError):
        valider_cible(domaine, port=443)


def test_production_refuse_port_non_443_et_ca(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    with pytest.raises(CibleBloqueeError):
        valider_cible("example.com", port=8441)
    with pytest.raises(CibleBloqueeError):
        valider_cible("example.com", port=443, ca_file="data/ca_test.pem")


def test_mode_dev_autorise_localhost_port_et_ca(monkeypatch):
    monkeypatch.setenv("TLS_AUDIT_MODE", "dev")
    assert valider_cible("localhost", port=8441, ca_file="data/ca_test.pem") == "localhost"


def test_dns_vers_ip_privee_ou_mixte_bloque_toute_la_requete(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)

    # Même si une IP publique est présente, une seule IP privée suffit à tout bloquer
    def faux_getaddrinfo(host, port, family=0, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", faux_getaddrinfo)
    with pytest.raises(CibleBloqueeError):
        resoudre_et_valider("piege.example.com", port=443)


def test_dns_ipv6_loopback_bloque(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
        ],
    )
    with pytest.raises(CibleBloqueeError):
        resoudre_et_valider("ipv6-loop.example.com", port=443)


def test_pinning_et_simulation_dns_rebinding(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    appels_dns = {"n": 0}
    ips_connectees: list[tuple[str, int]] = []

    def getaddrinfo_rebinding(host, port, family=0, type=0):
        appels_dns["n"] += 1
        if appels_dns["n"] == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    class FauxSocket:
        def __init__(self, family, socktype):
            pass

        def settimeout(self, t):
            pass

        def connect(self, addr):
            ips_connectees.append(addr)

        def close(self):
            pass

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo_rebinding)
    monkeypatch.setattr(socket, "socket", FauxSocket)

    # 1er appel : valide et se connecte directement à l'IP pinnée 93.184.216.34
    sock = ouvrir_connexion("rebinding.example.com", port=443)
    sock.close()
    assert ips_connectees == [("93.184.216.34", 443)]

    # 2e appel : le DNS a basculé vers 127.0.0.1 -> bloqué avant connect()
    with pytest.raises(CibleBloqueeError):
        ouvrir_connexion("rebinding.example.com", port=443)
    assert len(ips_connectees) == 1


def test_timeout_resolution_dns(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)

    def dns_lent(host, port, family=0, type=0):
        time.sleep(0.5)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", dns_lent)
    with pytest.raises(OSError, match="Délai de résolution DNS dépassé"):
        resoudre_et_valider("lent.example.com", port=443, timeout=0.05)


def test_hsts_et_audit_complet_serveurs_locaux_en_mode_dev(monkeypatch, tmp_path):
    monkeypatch.setenv("TLS_AUDIT_MODE", "dev")
    chemin_ca = str(tmp_path / "ca_test.pem")
    with ServeursTest(chemin_ca=chemin_ca, port_base=0) as srv:
        hsts_a = verifier_hsts("localhost", port=srv.ports["A"], cafile=chemin_ca)
        assert hsts_a.present is True
        assert hsts_a.duree == 31536000
        assert hsts_a.include_sous_domaines is True
        assert hsts_a.preload is True

        hsts_c = verifier_hsts("localhost", port=srv.ports["C"], cafile=chemin_ca)
        assert hsts_c.present is False

        hsts_auto = verifier_hsts("localhost", port=srv.ports["F_autosigne"], cafile=chemin_ca)
        assert hsts_auto.present is False
        assert "certificat invalide" in hsts_auto.erreur

        auditeur_a = Auditeur(port=srv.ports["A"], ca_file=chemin_ca)
        res_a = auditeur_a.auditer_domaine("localhost")
        assert (res_a.note, res_a.score) == ("A", 100)

        auditeur_c = Auditeur(port=srv.ports["C"], ca_file=chemin_ca)
        res_c = auditeur_c.auditer_domaine("localhost")
        assert (res_c.note, res_c.score) == ("C", 70)

        res_exp = Auditeur(port=srv.ports["F_expire"], ca_file=chemin_ca).auditer_domaine("localhost")
        assert res_exp.note == "F"

        res_nom = Auditeur(port=srv.ports["F_mauvais_nom"], ca_file=chemin_ca).auditer_domaine("localhost")
        assert res_nom.note == "F"

        res_auto = Auditeur(port=srv.ports["F_autosigne"], ca_file=chemin_ca).auditer_domaine("localhost")
        assert res_auto.note == "F"


def test_hsts_ne_suit_pas_redirection_et_borne_a_16ko(monkeypatch):
    import ssl
    from contextlib import nullcontext

    class FauxTLS:
        def __init__(self, payload: bytes):
            self._payload = payload
            self._pos = 0
            self.requetes: list[bytes] = []

        def settimeout(self, t):
            pass

        def sendall(self, data: bytes):
            self.requetes.append(data)

        def recv(self, n: int) -> bytes:
            morceau = self._payload[self._pos:self._pos + n]
            self._pos += len(morceau)
            return morceau

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FauxContexte:
        def __init__(self, payload: bytes):
            self.tls = FauxTLS(payload)

        def wrap_socket(self, sock, server_hostname=None):
            return self.tls

    # 1. Réponse 301 avec HSTS : une seule requête envoyée, pas de redirection suivie
    ctx_redir = FauxContexte(
        b"HTTP/1.1 301 Moved Permanently\r\n"
        b"Location: https://autre.example.com/\r\n"
        b"Strict-Transport-Security: max-age=31536000\r\n\r\n"
    )
    monkeypatch.setattr("tlsaudit.certificat.ouvrir_connexion", lambda *a, **k: nullcontext())
    monkeypatch.setattr("tlsaudit.certificat.ssl.create_default_context", lambda cafile=None: ctx_redir)

    res_redir = verifier_hsts("example.com")
    assert len(ctx_redir.tls.requetes) == 1
    assert res_redir.present is True
    assert res_redir.duree == 31536000

    # 2. En-têtes > 16 Ko sans fin d'en-tête -> erreur bornée
    ctx_geant = FauxContexte(b"HTTP/1.1 200 OK\r\nX-Pad: " + (b"A" * 20000))
    monkeypatch.setattr("tlsaudit.certificat.ssl.create_default_context", lambda cafile=None: ctx_geant)
    res_geant = verifier_hsts("example.com")
    assert res_geant.present is False
    assert "16 Ko" in res_geant.erreur

