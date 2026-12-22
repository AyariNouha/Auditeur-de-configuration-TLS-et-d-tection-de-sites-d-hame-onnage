"""Affichage des résultats d'audit dans le terminal."""
from tlsaudit.ia import niveau_risque_score
from tlsaudit.resultat import ResultatAudit

LIGNE = "=" * 60


def texte_version(version: str, accepte) -> str:
    """Décrit le résultat du test d'une version TLS."""
    obsolete = version in ("1.0", "1.1")
    if accepte is True:
        return "ACCEPTÉ (obsolète : danger)" if obsolete else "accepté"
    if accepte is False:
        return "refusé (bien)" if obsolete else "refusé"
    return "non testable ici"


def texte_suite(accepte) -> str:
    """Décrit le résultat du test d'une suite faible."""
    if accepte is True:
        return "ACCEPTÉ (danger)"
    if accepte is False:
        return "refusé (bien)"
    return "non testable ici"


def afficher_resultat(r: ResultatAudit, port: int = 443) -> None:
    """Affiche toutes les étapes de l'audit d'un domaine, puis sa note."""
    port_affiche = r.port if port == 443 and getattr(r, "port", 443) != 443 else port
    print(LIGNE)
    print(f"  AUDIT TLS : {r.domaine}:{port_affiche}")
    print(LIGNE)

    print("\n[1] Versions TLS")
    if r.versions_acceptees:
        for version, accepte in r.versions_acceptees.items():
            print(f"    TLS {version} : {texte_version(version, accepte)}")
    else:
        print("    non testé")

    print("\n[2] Suites de chiffrement faibles")
    if r.suites_testees:
        for nom, accepte in r.suites_testees.items():
            print(f"    {nom:<7}: {texte_suite(accepte)}")
    else:
        print("    non testé")

    print("\n[3] Certificat")
    c = r.certificat
    if c is None:
        print("    non analysé")
    else:
        print(f"    Émetteur       : {c.emetteur}")
        print(f"    Début          : {c.date_debut:%Y-%m-%d}")
        print(f"    Fin            : {c.date_fin:%Y-%m-%d} "
              f"({c.jours_restants()} jours restants)")
        print(f"    Noms couverts  : {', '.join(c.noms)}")
        print(f"    Nom correspond : {'oui' if c.nom_correspond(r.domaine) else 'NON'}")
        print(f"    Chaîne valide  : {'oui' if c.chaine_valide else 'NON'}")
        if not c.chaine_valide:
            print(f"    Raison         : {c.erreur_chaine}")

    print("\n[4] HSTS")
    h = r.hsts
    if h is None:
        print("    non vérifié")
    elif h.present:
        print(f"    HSTS présent      : oui ({h.duree // 86400} jours)")
        print(f"    includeSubDomains : {'oui' if h.include_sous_domaines else 'non'}")
        print(f"    preload           : {'oui' if h.preload else 'non'}")
    else:
        print("    HSTS présent      : NON")
        if h.erreur:
            print(f"    Raison            : {h.erreur}")

    print("\n[5] Note finale")
    print(f"    Note : {r.note}   (score {r.score}/100)")
    for raison in r.raisons:
        print(f"    - {raison}")

    if r.score_phishing is not None:
        niveau = niveau_risque_score(r.score_phishing)
        print(f"\n[6] Indice de ressemblance avec des certificats de phishing : "
              f"{round(r.score_phishing * 100)} % "
              f"({niveau} — Indice à faible fiabilité, pas une preuve)")
    else:
        print("\n[6] Indice de ressemblance avec des certificats de phishing : non calculé")

    if r.avertissements:
        print("\nAvertissements")
        for avertissement in r.avertissements:
            print(f"    ! {avertissement}")
    print(LIGNE)


def afficher_tableau(resultats: list) -> None:
    """Affiche un tableau récapitulatif : une ligne par domaine."""
    print(LIGNE)
    print(f"{'Domaine':<30}{'Note':<6}{'Score':<7}Problème principal")
    print("-" * len(LIGNE))
    for r in resultats:
        dom = f"{r.domaine}:{r.port}" if getattr(r, "port", 443) != 443 else r.domaine
        probleme = r.raisons[0] if r.raisons else ""
        print(f"{dom:<30}{r.note:<6}{r.score:<7}{probleme}")
    print(LIGNE)