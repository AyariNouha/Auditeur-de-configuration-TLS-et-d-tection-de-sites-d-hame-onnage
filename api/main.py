"""Application FastAPI exposant l'audit TLS passif de manière sécurisée.

Lancement en développement :
    set TLS_AUDIT_MODE=dev
    uvicorn api.main:app --reload
"""
import asyncio
from collections import deque
import logging
import os
import time
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from api.schemas import (
    AuditRequest,
    AuditResponse,
    CertificatResponse,
    HealthResponse,
    HstsResponse,
)
from tlsaudit.auditeur import Auditeur
from tlsaudit.ia import DetecteurPhishing
from tlsaudit.resultat import ResultatAudit
from tlsaudit.securite import CibleBloqueeError, est_mode_dev, resoudre_et_valider

logger = logging.getLogger("tlsaudit.api")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
logger.setLevel(logging.INFO)
logger.propagate = False

VERSIONS_CLES = ("1.0", "1.1", "1.2", "1.3")
SUITES_CLES = ("RC4", "3DES", "DES", "EXPORT", "NULL")


def _lire_origines_autorisees() -> list[str]:
    brut = os.environ.get("ALLOWED_ORIGINS", "")
    return [o.strip() for o in brut.split(",") if o.strip()]


def _extraire_ip_client(request: Request) -> str:
    entete = request.headers.get("x-forwarded-for", "")
    if entete:
        return entete.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "inconnue"


def _serialiser_resultat(
    r: ResultatAudit, detecteur: DetecteurPhishing
) -> AuditResponse:
    versions = {
        k: r.versions_acceptees.get(k, None) for k in VERSIONS_CLES
    }
    suites = {
        k: r.suites_testees.get(k, None) for k in SUITES_CLES
    }

    cert_resp: Optional[CertificatResponse] = None
    if r.certificat is not None:
        c = r.certificat
        cert_resp = CertificatResponse(
            emetteur=c.emetteur,
            date_debut=c.date_debut.isoformat(),
            date_fin=c.date_fin.isoformat(),
            jours_restants=c.jours_restants(),
            noms=list(c.noms),
            nom_correspond=c.nom_correspond(r.domaine),
            chaine_valide=c.chaine_valide,
            erreur_chaine=c.erreur_chaine,
        )

    hsts_resp: Optional[HstsResponse] = None
    if r.hsts is not None:
        h = r.hsts
        hsts_resp = HstsResponse(
            present=h.present,
            duree_jours=h.duree // 86400,
            include_sous_domaines=h.include_sous_domaines,
            preload=h.preload,
            erreur=h.erreur,
        )

    niveau = detecteur.niveau_risque(r.score_phishing)
    return AuditResponse(
        domaine=r.domaine,
        port=r.port,
        versions_acceptees=versions,
        suites_testees=suites,
        certificat=cert_resp,
        hsts=hsts_resp,
        score=r.score,
        note=r.note or "N/A",
        raisons=list(r.raisons),
        score_phishing=r.score_phishing,
        niveau_risque=niveau,
        erreur=r.erreur,
        avertissements=list(r.avertissements),
    )


def creer_app(
    *,
    concurrence_max: int = 4,
    timeout_audit_s: float = 45.0,
    limite_par_minute: int = 10,
    cache_ttl_s: float = 600.0,
    detecteur_phishing: Optional[DetecteurPhishing] = None,
) -> FastAPI:
    """Construit l'instance FastAPI avec ses limites de sécurité et son cache."""
    application = FastAPI(
        title="TLS-Audit API",
        description="API d'audit TLS passif et d'évaluation statistique du risque.",
        version="1.0.0",
    )

    origines = _lire_origines_autorisees()
    if origines:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=origines,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
        )

    detecteur = (
        detecteur_phishing if detecteur_phishing is not None else DetecteurPhishing()
    )
    semaphore = asyncio.Semaphore(concurrence_max)
    historique_ip: dict[str, deque[float]] = {}
    cache_resultats: dict[tuple[str, int], tuple[float, AuditResponse]] = {}

    def _verifier_rate_limit(ip_client: str) -> None:
        maintenant = time.monotonic()
        if len(historique_ip) > 2000:
            # Purge légère des entrées expirées pour borner la mémoire
            inactifs = [
                k for k, dq in historique_ip.items()
                if not dq or (maintenant - dq[-1]) > 60.0
            ]
            for k in inactifs:
                del historique_ip[k]

        file_ip = historique_ip.setdefault(ip_client, deque())
        while file_ip and (maintenant - file_ip[0]) > 60.0:
            file_ip.popleft()
        if len(file_ip) >= limite_par_minute:
            raise HTTPException(
                status_code=429,
                detail="Trop de requêtes : limite de 10 audits par minute atteinte. Veuillez patienter.",
            )
        file_ip.append(maintenant)

    def _lire_cache(cle: tuple[str, int]) -> Optional[AuditResponse]:
        entree = cache_resultats.get(cle)
        if entree is None:
            return None
        expire_a, reponse = entree
        if time.monotonic() > expire_a:
            del cache_resultats[cle]
            return None
        return reponse

    def _ecrire_cache(cle: tuple[str, int], reponse: AuditResponse) -> None:
        if len(cache_resultats) >= 500:
            premiere = next(iter(cache_resultats))
            del cache_resultats[premiere]
        cache_resultats[cle] = (time.monotonic() + cache_ttl_s, reponse)

    @application.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            mode="dev" if est_mode_dev() else "production",
            modele_ia_charge=detecteur.modele is not None,
        )

    @application.post("/audit", response_model=AuditResponse)
    async def auditer(corps: AuditRequest, request: Request) -> AuditResponse:
        debut = time.monotonic()
        ca_file = os.environ.get("TLS_AUDIT_CA_FILE") if est_mode_dev() else None

        # 1. Validation anti-SSRF et résolution DNS avant tout audit (400 si bloqué)
        try:
            cible = await asyncio.to_thread(
                resoudre_et_valider,
                corps.domaine,
                corps.port,
                5.0,
                ca_file,
            )
            domaine_valide = cible.domaine
        except CibleBloqueeError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        except OSError:
            # Domaine syntaxiquement valide mais DNS introuvable / injoignable -> traité par l'Auditeur (200 N/A)
            domaine_valide = corps.domaine.strip().lower().rstrip(".")

        # 2. Limitation de débit par IP (10 req/min)
        _verifier_rate_limit(_extraire_ip_client(request))

        # 3. Cache mémoire de 10 minutes par (domaine, port)
        cle_cache = (domaine_valide, corps.port)
        en_cache = _lire_cache(cle_cache)
        if en_cache is not None:
            duree = time.monotonic() - debut
            logger.info("domaine=%s duree=%.2fs note=%s (cache)", domaine_valide, duree, en_cache.note)
            return en_cache

        # 4. Concurrence globale bornée
        try:
            await asyncio.wait_for(semaphore.acquire(), timeout=0.05)
        except TimeoutError as err:
            raise HTTPException(
                status_code=503,
                detail="Serveur occupé : trop d'audits simultanés, veuillez réessayer.",
            ) from err

        try:
            auditeur = Auditeur(
                port=corps.port,
                delai=0.0,
                ca_file=ca_file,
                detecteur_phishing=detecteur,
                lever_si_bloquee=True,
            )
            resultat = await asyncio.wait_for(
                asyncio.to_thread(auditeur.auditer_domaine, domaine_valide),
                timeout=timeout_audit_s,
            )
        except CibleBloqueeError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        except TimeoutError as err:
            raise HTTPException(
                status_code=504,
                detail=f"Délai d'audit dépassé ({int(timeout_audit_s)} s) : le serveur cible ne répond pas à temps.",
            ) from err
        finally:
            semaphore.release()

        reponse = _serialiser_resultat(resultat, detecteur)
        _ecrire_cache(cle_cache, reponse)
        duree = time.monotonic() - debut
        logger.info("domaine=%s duree=%.2fs note=%s", reponse.domaine, duree, reponse.note)
        return reponse

    return application


app = creer_app()
