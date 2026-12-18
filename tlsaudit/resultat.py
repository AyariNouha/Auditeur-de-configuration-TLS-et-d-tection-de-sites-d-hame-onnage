"""ResultatAudit : la « fiche » qui regroupe tous les résultats d'un domaine."""
from dataclasses import dataclass, field
from typing import Optional

from tlsaudit.certificat import AnalyseCertificat, VerificationHSTS


@dataclass
class ResultatAudit:
    """Résultats de l'audit d'un domaine."""
    domaine: str
    versions_acceptees: dict = field(default_factory=dict)  # {"1.0": False, ...}
    suites_testees: dict = field(default_factory=dict)      # {"RC4": False, ...}
    suites_faibles: list = field(default_factory=list)      # ["NULL", ...]
    certificat: Optional[AnalyseCertificat] = None
    hsts: Optional[VerificationHSTS] = None
    score: int = 0
    note: str = ""
    raisons: list = field(default_factory=list)  # pourquoi cette note
    score_phishing: Optional[float] = None       # rempli à l'étape IA
    erreur: str = ""                              # domaine injoignable
    avertissements: list = field(default_factory=list)  # tests ayant échoué
    port: int = 443