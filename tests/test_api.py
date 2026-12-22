"""Tests unitaires et bout-en-bout (mode dev) de l'API FastAPI TLS-Audit."""
from datetime import datetime, timedelta, timezone
import socket
import time

from fastapi.testclient import TestClient
import pytest

from api.main import creer_app
from serveur_test import ServeursTest
from tlsaudit.certificat import AnalyseCertificat, VerificationHSTS
from tlsaudit.resultat import ResultatAudit


def _faux_resultat_complet(domaine: str = "example.com", port: int = 443) -> ResultatAudit:
    maintenant = datetime.now(timezone.utc)
    return ResultatAudit(
        domaine=domaine,
        port=port,
        versions_acceptees={"1.0": False, "1.1": False, "1.2": True, "1.3": True},
        suites_testees={"RC4": None, "3DES": None, "DES": None, "EXPORT": None, "NULL": False},
        suites_faibles=[],
        certificat=AnalyseCertificat(
            emetteur="CN=Test CA",
            date_debut=maintenant - timedelta(days=30),
            date_fin=maintenant + timedelta(days=60),
            noms=[domaine],
            chaine_valide=True,
            erreur_chaine="",
        ),
        hsts=VerificationHSTS(
            present=True, duree=31536000, include_sous_domaines=True, preload=False
        ),
        score=100,
        note="A",
        raisons=["Aucun problème détecté"],
        score_phishing=0.18,
        erreur="",
        avertissements=[],
    )


def test_health_endpoint(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    client = TestClient(creer_app())
    rep = client.get("/health")
    assert rep.status_code == 200
    data = rep.json()
    assert data["status"] == "ok"
    assert data["mode"] == "production"
    assert isinstance(data["modele_ia_charge"], bool)


def test_confirmation_autorisation_obligatoire_422(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    client = TestClient(creer_app())

    rep1 = client.post("/audit", json={"domaine": "example.com"})
    assert rep1.status_code == 422

    rep2 = client.post(
        "/audit",
        json={"domaine": "example.com", "confirme_autorisation": False},
    )
    assert rep2.status_code == 422


@pytest.mark.parametrize("payload", [
    {"domaine": "localhost", "confirme_autorisation": True},
    {"domaine": "127.0.0.1", "confirme_autorisation": True},
    {"domaine": "169.254.169.254", "confirme_autorisation": True},
    {"domaine": "intranet", "confirme_autorisation": True},
    {"domaine": "service.internal", "confirme_autorisation": True},
    {"domaine": "example.com", "port": 8441, "confirme_autorisation": True},
])
def test_cibles_bloquees_renvoient_4xx_francais(payload, monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    client = TestClient(creer_app())
    rep = client.post("/audit", json=payload)
    assert 400 <= rep.status_code < 500
    assert rep.json()["detail"]


def test_dns_vers_ip_privee_renvoie_400(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))],
    )
    client = TestClient(creer_app())
    rep = client.post(
        "/audit",
        json={"domaine": "interne.example.com", "confirme_autorisation": True},
    )
    assert rep.status_code == 400
    assert "bloquée" in rep.json()["detail"].lower()


def test_domaine_injoignable_renvoie_200_NA(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("DNS introuvable")),
    )
    client = TestClient(creer_app())
    rep = client.post(
        "/audit",
        json={"domaine": "inexistant.invalid", "confirme_autorisation": True},
    )
    assert rep.status_code == 200
    data = rep.json()
    assert data["note"] == "N/A"
    assert data["certificat"] is None
    assert data["hsts"] is None
    assert data["score_phishing"] is None
    assert data["niveau_risque"] is None
    assert "Connexion impossible" in data["erreur"]


def test_cache_10_minutes_evite_second_audit(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    appels = {"n": 0}

    def faux_audit(self, domaine):
        appels["n"] += 1
        return _faux_resultat_complet(domaine)

    monkeypatch.setattr("api.main.Auditeur.auditer_domaine", faux_audit)
    client = TestClient(creer_app(cache_ttl_s=600.0))

    r1 = client.post("/audit", json={"domaine": "example.com", "confirme_autorisation": True})
    r2 = client.post("/audit", json={"domaine": "example.com", "confirme_autorisation": True})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert appels["n"] == 1
    assert r1.json()["niveau_risque"] == "faible"


def test_rate_limit_par_ip(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    monkeypatch.setattr(
        "api.main.Auditeur.auditer_domaine",
        lambda self, domaine: _faux_resultat_complet(domaine),
    )
    client = TestClient(creer_app(limite_par_minute=3))

    for i in range(3):
        rep = client.post(
            "/audit",
            json={"domaine": f"s{i}.example.com", "confirme_autorisation": True},
        )
        assert rep.status_code == 200

    rep_bloquee = client.post(
        "/audit",
        json={"domaine": "s99.example.com", "confirme_autorisation": True},
    )
    assert rep_bloquee.status_code == 429
    assert "Trop de requêtes" in rep_bloquee.json()["detail"]


def test_timeout_global_audit(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    def audit_lent(self, domaine):
        time.sleep(0.3)
        return _faux_resultat_complet(domaine)

    monkeypatch.setattr("api.main.Auditeur.auditer_domaine", audit_lent)
    client = TestClient(creer_app(timeout_audit_s=0.05))
    rep = client.post(
        "/audit",
        json={"domaine": "lent.example.com", "confirme_autorisation": True},
    )
    assert rep.status_code == 504
    assert "Délai d'audit dépassé" in rep.json()["detail"]


def test_concurrence_globale_limitee_503(monkeypatch):
    import asyncio
    import threading
    import httpx

    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    en_cours = threading.Event()
    liberer = threading.Event()

    def audit_bloquant(self, domaine):
        en_cours.set()
        liberer.wait(timeout=2.0)
        return _faux_resultat_complet(domaine)

    monkeypatch.setattr("api.main.Auditeur.auditer_domaine", audit_bloquant)
    app_test = creer_app(concurrence_max=1)

    async def scenario():
        transport = httpx.ASGITransport(app=app_test)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            t1 = asyncio.create_task(
                client.post("/audit", json={"domaine": "un.example.com", "confirme_autorisation": True})
            )
            while not en_cours.is_set():
                await asyncio.sleep(0.01)
            r2 = await client.post(
                "/audit", json={"domaine": "deux.example.com", "confirme_autorisation": True}
            )
            liberer.set()
            r1 = await t1
            return r1, r2

    r1, r2 = asyncio.run(scenario())
    assert r1.status_code == 200
    assert r2.status_code == 503
    assert "Serveur occupé" in r2.json()["detail"]


def test_cors_limite_aux_origines_autorisees(monkeypatch):
    monkeypatch.delenv("TLS_AUDIT_MODE", raising=False)
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://tls-audit.vercel.app")
    client = TestClient(creer_app())

    rep_ok = client.options(
        "/audit",
        headers={
            "Origin": "https://tls-audit.vercel.app",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert rep_ok.headers.get("access-control-allow-origin") == "https://tls-audit.vercel.app"

    rep_ko = client.options(
        "/audit",
        headers={
            "Origin": "https://autre-site.evil",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in rep_ko.headers


def test_api_e2e_serveurs_locaux_en_mode_dev(monkeypatch, tmp_path):
    monkeypatch.setenv("TLS_AUDIT_MODE", "dev")
    chemin_ca = str(tmp_path / "ca_test.pem")
    monkeypatch.setenv("TLS_AUDIT_CA_FILE", chemin_ca)

    client = TestClient(creer_app())
    cles_attendues = {
        "domaine", "port", "versions_acceptees", "suites_testees",
        "certificat", "hsts", "score", "note", "raisons",
        "score_phishing", "niveau_risque", "erreur", "avertissements",
    }

    with ServeursTest(chemin_ca=chemin_ca, port_base=0) as srv:
        r_a = client.post(
            "/audit",
            json={"domaine": "localhost", "port": srv.ports["A"], "confirme_autorisation": True},
        )
        assert r_a.status_code == 200
        data_a = r_a.json()
        assert set(data_a.keys()) == cles_attendues
        assert data_a["note"] == "A"
        assert data_a["score"] == 100
        assert data_a["hsts"]["present"] is True
        assert data_a["hsts"]["duree_jours"] == 365
        assert data_a["certificat"]["chaine_valide"] is True

        r_c = client.post(
            "/audit",
            json={"domaine": "localhost", "port": srv.ports["C"], "confirme_autorisation": True},
        )
        assert r_c.status_code == 200
        assert r_c.json()["note"] == "C"
        assert r_c.json()["score"] == 70

        for cle in ("F_expire", "F_mauvais_nom", "F_autosigne"):
            r_f = client.post(
                "/audit",
                json={"domaine": "localhost", "port": srv.ports[cle], "confirme_autorisation": True},
            )
            assert r_f.status_code == 200
            assert r_f.json()["note"] == "F"
