"""Modèles Pydantic (requête et réponse) de l'API REST TLS-Audit."""
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator


class AuditRequest(BaseModel):
    """Corps de la requête POST /audit (un domaine par appel)."""
    domaine: str = Field(..., min_length=1, max_length=255)
    confirme_autorisation: bool = Field(
        ..., description="Confirmation obligatoire d'autorisation de test."
    )
    port: int = Field(default=443, ge=1, le=65535)

    @field_validator("confirme_autorisation")
    @classmethod
    def verifier_confirmation(cls, valeur: bool) -> bool:
        if valeur is not True:
            raise ValueError(
                "Vous devez confirmer avoir l'autorisation de tester ce domaine."
            )
        return valeur


class CertificatResponse(BaseModel):
    """Détails du certificat X.509 retournés par l'API."""
    emetteur: str
    date_debut: str
    date_fin: str
    jours_restants: int
    noms: list[str]
    nom_correspond: bool
    chaine_valide: bool
    erreur_chaine: str


class HstsResponse(BaseModel):
    """Détails de l'en-tête Strict-Transport-Security."""
    present: bool
    duree_jours: int
    include_sous_domaines: bool
    preload: bool
    erreur: str


class AuditResponse(BaseModel):
    """Contrat JSON exact renvoyé par POST /audit."""
    domaine: str
    port: int
    versions_acceptees: dict[Literal["1.0", "1.1", "1.2", "1.3"], Optional[bool]]
    suites_testees: dict[Literal["RC4", "3DES", "DES", "EXPORT", "NULL"], Optional[bool]]
    certificat: Optional[CertificatResponse]
    hsts: Optional[HstsResponse]
    score: int
    note: Literal["A", "B", "C", "D", "E", "F", "N/A"]
    raisons: list[str]
    score_phishing: Optional[float]
    niveau_risque: Optional[Literal["faible", "moyen", "eleve"]]
    erreur: str
    avertissements: list[str]


class HealthResponse(BaseModel):
    """Réponse de l'endpoint GET /health."""
    status: str
    mode: Literal["production", "dev"]
    modele_ia_charge: bool
