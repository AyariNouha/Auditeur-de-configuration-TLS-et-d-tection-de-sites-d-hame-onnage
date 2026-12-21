"""Collecte passive de caractéristiques TLS pour l'entraînement du détecteur IA.

Règles strictes :
- Handshake TLS passif uniquement (port 443) : aucune requête HTTP, aucune page ouverte.
- Cache local des listes brutes dans data/brut/ (ignoré par Git).
- Échantillonnage stratifié sur tout le classement légitime (rangs bas inclus).
- Une seule ligne par domaine enregistrable ; plateformes partagées détectées via PSL.
- Filtrage anti-SSRF : aucune adresse privée, loopback ou link-local n'est contactée.
- Reprise possible après arrêt et journalisation des échecs dans data/brut/.

Usage :
    python scripts/collecter_donnees.py --par-classe 2000
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import date, datetime, timezone
import io
import ipaddress
import json
import os
import random
import socket
import ssl
import sys
import time
from urllib.parse import urlparse
import zipfile

import certifi
from cryptography import x509
import requests

RACINE_PROJET = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RACINE_PROJET not in sys.path:
    sys.path.insert(0, RACINE_PROJET)

from tlsaudit.auditeur import valider_domaine
from tlsaudit.certificat import AnalyseCertificat, _noms_couverts
from tlsaudit.ia import (
    DetecteurPhishing,
    NOMS_CARACTERISTIQUES,
    domaine_enregistrable,
    est_plateforme_partagee,
    profondeur_sous_domaine,
)

USER_AGENT = "TLS-Audit-projet-etudiant"
DOSSIER_BRUT = os.path.join(RACINE_PROJET, "data", "brut")
CHEMIN_DATASET_DEFAUT = os.path.join(RACINE_PROJET, "data", "dataset_phishing.csv")
CHEMIN_ECHECS_DEFAUT = os.path.join(DOSSIER_BRUT, "echecs_collecte.csv")
CHEMIN_META_SOURCES = os.path.join(DOSSIER_BRUT, "sources_meta.json")

URL_TRANCO_API = "https://tranco-list.eu/api/lists/date/latest"
URL_MAJESTIC = "https://downloads.majestic.com/majestic_million.csv"
URL_PHISHING_DB = (
    "https://raw.githubusercontent.com/Phishing-Database/"
    "Phishing.Database/master/phishing-domains-ACTIVE.txt"
)
URL_PHISHTANK = "https://data.phishtank.com/data/online-valid.csv"

COLONNES_DATASET = [
    "domaine",
    "label",
    "source",
    "date_collecte",
    "domaine_enregistrable",
    "plateforme_partagee",
    "profondeur_sous_domaine",
    *NOMS_CARACTERISTIQUES,
]

# Plage CGNAT RFC 6598 (100.64.0.0/10)
_RESEAU_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _ip_est_publique(texte_ip: str) -> bool:
    """True uniquement si l'adresse IP est publiquement routable."""
    try:
        ip = ipaddress.ip_address(texte_ip)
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


def _est_ip_litterale(texte: str) -> bool:
    try:
        ipaddress.ip_address(texte)
        return True
    except ValueError:
        return False


def _telecharger_avec_cache(
    url: str, chemin_cache: str, timeout: float = 30.0
) -> tuple[bytes, str]:
    """Télécharge une liste une seule fois et la met en cache dans data/brut/.

    Retourne (contenu, date_telechargement_iso).
    """
    os.makedirs(os.path.dirname(chemin_cache), exist_ok=True)
    if os.path.isfile(chemin_cache) and os.path.getsize(chemin_cache) > 0:
        print(f"  [cache] Utilisation de {os.path.basename(chemin_cache)}")
        mtime = datetime.fromtimestamp(
            os.path.getmtime(chemin_cache), tz=timezone.utc
        ).date().isoformat()
        with open(chemin_cache, "rb") as f:
            return f.read(), mtime

    print(f"  [téléchargement] {url}")
    reponse = requests.get(
        url,
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
    )
    reponse.raise_for_status()
    contenu = reponse.content
    with open(chemin_cache, "wb") as f:
        f.write(contenu)
    time.sleep(1.0)
    return contenu, date.today().isoformat()


def _enregistrer_meta_sources(meta: dict) -> None:
    """Sauvegarde les métadonnées de reproductibilité dans data/brut/sources_meta.json."""
    os.makedirs(DOSSIER_BRUT, exist_ok=True)
    with open(CHEMIN_META_SOURCES, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


def charger_domaines_legitimes(
    limite_brute: int = 20000, graine: int = 42
) -> tuple[list[tuple[str, str]], dict]:
    """Charge des domaines légitimes échantillonnés sur TOUT le classement Tranco."""
    domaines: list[str] = []
    nom_source = "tranco"
    meta_source: dict = {}

    try:
        meta_json, _ = _telecharger_avec_cache(
            URL_TRANCO_API, os.path.join(DOSSIER_BRUT, "tranco_meta.json")
        )
        info_tranco = json.loads(meta_json.decode("utf-8"))
        url_liste = info_tranco["download"]
        contenu_tranco, date_dl = _telecharger_avec_cache(
            url_liste, os.path.join(DOSSIER_BRUT, "tranco_top1m.csv"), timeout=60.0
        )
        meta_source = {
            "source_legitime": "tranco",
            "tranco_list_id": info_tranco.get("list_id", ""),
            "tranco_created_on": info_tranco.get("created_on", ""),
            "tranco_date_telechargement": date_dl,
        }
        if zipfile.is_zipfile(io.BytesIO(contenu_tranco)):
            with zipfile.ZipFile(io.BytesIO(contenu_tranco)) as zf:
                with zf.open(zf.namelist()[0]) as csv_f:
                    lecteur = csv.reader(io.TextIOWrapper(csv_f, encoding="utf-8"))
                    for ligne in lecteur:
                        if len(ligne) >= 2:
                            dom = valider_domaine(ligne[1])
                            if dom and dom != "localhost" and not _est_ip_litterale(dom):
                                domaines.append(dom)
        else:
            lecteur = csv.reader(
                io.StringIO(contenu_tranco.decode("utf-8", errors="replace"))
            )
            for ligne in lecteur:
                if len(ligne) >= 2:
                    dom = valider_domaine(ligne[1])
                    if dom and dom != "localhost" and not _est_ip_litterale(dom):
                        domaines.append(dom)
    except Exception as err:
        print(f"  [avertissement] Tranco indisponible ({err}), repli sur Majestic Million.")
        nom_source = "majestic_million"
        contenu_csv, date_dl = _telecharger_avec_cache(
            URL_MAJESTIC, os.path.join(DOSSIER_BRUT, "majestic_million.csv"), timeout=60.0
        )
        meta_source = {
            "source_legitime": "majestic_million",
            "majestic_date_telechargement": date_dl,
        }
        lecteur = csv.DictReader(
            io.StringIO(contenu_csv.decode("utf-8", errors="replace"))
        )
        for ligne in lecteur:
            dom = valider_domaine(ligne.get("Domain", ""))
            if dom and dom != "localhost" and not _est_ip_litterale(dom):
                domaines.append(dom)

    # Échantillonnage stratifié sur 5 tranches de classement (haut, moyen et bas de liste)
    rng = random.Random(graine)
    n = len(domaines)
    bornes = [
        (0, min(1000, n)),
        (1000, min(10000, n)),
        (10000, min(100000, n)),
        (100000, min(500000, n)),
        (500000, n),
    ]
    par_tranche = max(1, limite_brute // len(bornes))
    echantillon: list[tuple[str, str]] = []
    reg_vus: set[str] = set()
    for debut, fin in bornes:
        if debut >= fin:
            continue
        tranche = list(domaines[debut:fin])
        rng.shuffle(tranche)
        ajoutes = 0
        for dom in tranche:
            if est_plateforme_partagee(dom):
                continue
            reg = domaine_enregistrable(dom)
            if reg in reg_vus:
                continue
            reg_vus.add(reg)
            echantillon.append((dom, nom_source))
            ajoutes += 1
            if ajoutes >= par_tranche:
                break
    rng.shuffle(echantillon)
    return echantillon, meta_source


def _extraire_domaine_url(texte: str) -> str | None:
    """Extrait et valide le nom d'hôte d'une URL ou d'un domaine brut."""
    entree = texte.strip()
    if not entree:
        return None
    if "://" in entree:
        hote = urlparse(entree).hostname or ""
    else:
        hote = entree.split("/")[0].split(":")[0]
    dom = valider_domaine(hote)
    if not dom or dom == "localhost" or _est_ip_litterale(dom):
        return None
    return dom


def charger_domaines_phishing(
    limite_propres: int = 20000,
    limite_plateformes: int = 1000,
    graine: int = 42,
) -> tuple[list[tuple[str, str]], dict]:
    """Charge des candidats phishing (PhishTank + Phishing.Database), sans doublon eTLD+1."""
    rng = random.Random(graine)
    reg_vus: set[str] = set()
    meta_phish: dict = {}

    def _collecter_source(
        lignes: list[str], nom_src: str, quota_propres: int, quota_plateformes: int
    ) -> list[tuple[str, str]]:
        rng.shuffle(lignes)
        res: list[tuple[str, str]] = []
        nb_propres = 0
        nb_plat = 0
        for brute in lignes:
            dom = _extraire_domaine_url(brute)
            if not dom:
                continue
            reg = domaine_enregistrable(dom)
            if not reg or reg in reg_vus:
                continue
            est_plat = est_plateforme_partagee(dom)
            if est_plat:
                if nb_plat >= quota_plateformes:
                    continue
                nb_plat += 1
            else:
                if nb_propres >= quota_propres:
                    continue
                nb_propres += 1
            reg_vus.add(reg)
            res.append((dom, nom_src))
            if nb_propres >= quota_propres and nb_plat >= quota_plateformes:
                break
        return res

    # 1. PhishTank
    liste_pt: list[tuple[str, str]] = []
    try:
        contenu_pt, date_pt = _telecharger_avec_cache(
            URL_PHISHTANK, os.path.join(DOSSIER_BRUT, "phishtank_online.csv"), timeout=60.0
        )
        meta_phish["phishtank_date_telechargement"] = date_pt
        urls_pt = [
            row.get("url", "")
            for row in csv.DictReader(io.StringIO(contenu_pt.decode("utf-8", errors="replace")))
        ]
        liste_pt = _collecter_source(
            urls_pt, "phishtank", limite_propres // 2, limite_plateformes // 2
        )
    except Exception as err:
        print(f"  [avertissement] PhishTank indisponible ({err}).")

    # 2. Phishing.Database (MIT)
    liste_pdb: list[tuple[str, str]] = []
    try:
        contenu_pdb, date_pdb = _telecharger_avec_cache(
            URL_PHISHING_DB,
            os.path.join(DOSSIER_BRUT, "phishing_database_active.txt"),
            timeout=60.0,
        )
        meta_phish["phishing_database_date_telechargement"] = date_pdb
        lignes_pdb = contenu_pdb.decode("utf-8", errors="replace").splitlines()
        restant_propres = limite_propres - sum(1 for d, _ in liste_pt if not est_plateforme_partagee(d))
        restant_plat = limite_plateformes - sum(1 for d, _ in liste_pt if est_plateforme_partagee(d))
        liste_pdb = _collecter_source(
            lignes_pdb, "phishing_database", restant_propres, restant_plat
        )
    except Exception as err:
        print(f"  [avertissement] Phishing.Database indisponible ({err}).")

    candidats = liste_pt + liste_pdb
    rng.shuffle(candidats)
    return candidats, meta_phish


def _collecter_un_domaine(
    domaine: str,
    label: int,
    source: str,
    date_jour: str,
    timeout: float = 5.0,
) -> tuple[bool, list | tuple[str, str, int, str]]:
    """Effectue un handshake TLS passif sur port 443 et extrait les variables."""
    try:
        infos = socket.getaddrinfo(domaine, 443, type=socket.SOCK_STREAM)
    except OSError as err:
        return False, (domaine, source, label, f"DNS impossible : {err}")

    ips_valides: list[tuple[int, str]] = []
    for famille, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        if not _ip_est_publique(ip_str):
            return False, (domaine, source, label, f"IP non publique ignorée : {ip_str}")
        if (famille, ip_str) not in ips_valides:
            ips_valides.append((famille, ip_str))

    if not ips_valides:
        return False, (domaine, source, label, "Aucune IP résolue")

    famille, ip_cible = ips_valides[0]
    cert_der = None
    chaine_valide = False
    erreur_chaine = ""

    # Un seul handshake TLS par domaine (CERT_NONE pour lire le cert même invalide) ;
    # on tente d'abord CERT_REQUIRED afin de vérifier la chaîne en un seul échange si valide.
    ctx_strict = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.socket(famille, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip_cible, 443))
            with ctx_strict.wrap_socket(sock, server_hostname=domaine) as tls:
                cert_der = tls.getpeercert(binary_form=True)
                chaine_valide = True
    except ssl.SSLCertVerificationError as err:
        erreur_chaine = err.verify_message
    except OSError as err:
        return False, (domaine, source, label, f"Connexion TLS échouée : {err}")

    if cert_der is None:
        ctx_brut = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_brut.check_hostname = False
        ctx_brut.verify_mode = ssl.CERT_NONE
        try:
            with socket.socket(famille, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((ip_cible, 443))
                with ctx_brut.wrap_socket(sock, server_hostname=domaine) as tls:
                    cert_der = tls.getpeercert(binary_form=True)
        except OSError as err:
            return False, (domaine, source, label, f"Lecture certificat impossible : {err}")

    if not cert_der:
        return False, (domaine, source, label, "Certificat absent")

    try:
        cert_x509 = x509.load_der_x509_certificate(cert_der)
        analyse = AnalyseCertificat(
            emetteur=cert_x509.issuer.rfc4514_string(),
            date_debut=cert_x509.not_valid_before_utc,
            date_fin=cert_x509.not_valid_after_utc,
            noms=_noms_couverts(cert_x509),
            chaine_valide=chaine_valide,
            erreur_chaine=erreur_chaine,
        )
        vecteur = DetecteurPhishing.extraire_caracteristiques(analyse, domaine)
    except Exception as err:
        return False, (domaine, source, label, f"Certificat illisible : {err}")
    ligne = [
        domaine,
        label,
        source,
        date_jour,
        domaine_enregistrable(domaine),
        int(est_plateforme_partagee(domaine)),
        profondeur_sous_domaine(domaine),
        *vecteur,
    ]
    return True, ligne


def _charger_deja_traites(
    chemin_csv: str, chemin_echecs: str
) -> tuple[set[str], set[str], dict[int, int], dict[int, int]]:
    """Lit les domaines et eTLD+1 déjà collectés ou échoués pour la reprise."""
    deja_vus: set[str] = set()
    reg_reussis: set[str] = set()
    compteurs_propres = {0: 0, 1: 0}
    compteurs_plateformes = {0: 0, 1: 0}

    if os.path.isfile(chemin_csv):
        with open(chemin_csv, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                dom = row.get("domaine", "")
                reg = row.get("domaine_enregistrable", "")
                if dom:
                    deja_vus.add(dom)
                if reg:
                    reg_reussis.add(reg)
                if row.get("label") in ("0", "1"):
                    lbl = int(row["label"])
                    if row.get("plateforme_partagee") == "1":
                        compteurs_plateformes[lbl] += 1
                    else:
                        compteurs_propres[lbl] += 1

    if os.path.isfile(chemin_echecs):
        with open(chemin_echecs, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                dom = row.get("domaine", "")
                if dom:
                    deja_vus.add(dom)
    return deja_vus, reg_reussis, compteurs_propres, compteurs_plateformes


def collecter_classe(
    candidats: list[tuple[str, str]],
    label: int,
    cible_propres: int,
    max_plateformes: int,
    deja_propres: int,
    deja_plateformes: int,
    deja_vus: set[str],
    reg_reussis: set[str],
    ecrivain_csv,
    fichier_csv,
    ecrivain_echecs,
    fichier_echecs,
    workers: int,
    timeout: float,
    date_jour: str,
) -> tuple[int, int, int, int]:
    """Collecte une classe jusqu'à `cible_propres` succès hors plateformes partagées."""
    propres = deja_propres
    plateformes = deja_plateformes
    echecs = 0
    nouveaux = 0
    index = 0
    taille_lot = max(workers * 3, 60)

    while propres < cible_propres and index < len(candidats):
        lot: list[tuple[str, str]] = []
        while index < len(candidats) and len(lot) < taille_lot:
            dom, src = candidats[index]
            index += 1
            if dom in deja_vus:
                continue
            reg = domaine_enregistrable(dom)
            if reg in reg_reussis:
                continue
            if est_plateforme_partagee(dom) and plateformes >= max_plateformes:
                continue
            lot.append((dom, src))

        if not lot:
            break

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futurs = {
                pool.submit(_collecter_un_domaine, dom, label, src, date_jour, timeout): dom
                for dom, src in lot
            }
            for futur in as_completed(futurs):
                ok, payload = futur.result()
                if ok:
                    dom, _, _, _, reg, est_plat, *_ = payload
                    if reg in reg_reussis:
                        continue
                    if est_plat == 1:
                        if plateformes >= max_plateformes:
                            continue
                        plateformes += 1
                    else:
                        if propres >= cible_propres:
                            continue
                        propres += 1
                    ecrivain_csv.writerow(payload)
                    reg_reussis.add(reg)
                    deja_vus.add(dom)
                    nouveaux += 1
                else:
                    ecrivain_echecs.writerow(payload)
                    deja_vus.add(payload[0])
                    echecs += 1
            fichier_csv.flush()
            fichier_echecs.flush()

        print(
            f"  [classe {label}] propres={propres}/{cible_propres}, "
            f"plateformes={plateformes}/{max_plateformes}, "
            f"échecs_session={echecs}"
        )

    return propres, plateformes, nouveaux, echecs


def _afficher_stats_dataset(chemin_csv: str, chemin_echecs: str) -> None:
    """Affiche le bilan complet demandé (classes, sources, plateformes, échecs, moyennes)."""
    if not os.path.isfile(chemin_csv):
        return
    import pandas as pd

    df = pd.read_csv(chemin_csv)
    print("\n=== Résumé détaillé du dataset ===")
    print(f"Total lignes : {len(df)} | Domaines enregistrables uniques : {df['domaine_enregistrable'].nunique()}")
    print("\nRépartition par classe et plateforme_partagee :")
    print(df.groupby(["label", "plateforme_partagee"]).size().to_string())
    print("\nRépartition par source et label :")
    print(df.groupby(["label", "source"]).size().to_string())

    cols_num = ["profondeur_sous_domaine", *NOMS_CARACTERISTIQUES]
    print("\nMoyennes des variables (tous) :")
    print(df.groupby("label")[cols_num].mean().round(3).to_string())
    df_propres = df[df["plateforme_partagee"] == 0]
    if not df_propres.empty:
        print("\nMoyennes des variables (domaines propres uniquement, plateforme_partagee == 0) :")
        print(df_propres.groupby("label")[cols_num].mean().round(3).to_string())

    if os.path.isfile(chemin_echecs):
        ech = pd.read_csv(chemin_echecs)
        print(f"\nÉchecs cumulés : {len(ech)}")
        if not ech.empty:
            print(ech.groupby("label")["raison"].apply(lambda s: s.str.split(":").str[0].value_counts()).to_string())


def lire_arguments() -> argparse.Namespace:
    parseur = argparse.ArgumentParser(
        description="Collecte passive de certificats TLS pour l'entraînement IA."
    )
    parseur.add_argument(
        "--par-classe", type=int, default=2000,
        help="cible de domaines propres par classe (défaut : 2000)",
    )
    parseur.add_argument(
        "--max-plateformes", type=int, default=500,
        help="plafond de domaines phishing sur plateforme partagée (défaut : 500)",
    )
    parseur.add_argument(
        "--workers", type=int, default=20,
        help="nombre maximal de connexions parallèles (max 20, défaut : 20)",
    )
    parseur.add_argument(
        "--timeout", type=float, default=5.0,
        help="délai maximal par connexion en secondes (défaut : 5.0)",
    )
    parseur.add_argument(
        "--output", default=CHEMIN_DATASET_DEFAUT,
        help="fichier CSV de sortie des caractéristiques",
    )
    parseur.add_argument(
        "--sans-reprise", action="store_true",
        help="repart de zéro et écrase les fichiers de collecte existants",
    )
    args = parseur.parse_args()
    if args.workers < 1 or args.workers > 20:
        parseur.error("--workers doit être compris entre 1 et 20")
    if args.timeout <= 0 or args.timeout > 10:
        parseur.error("--timeout doit être compris entre 0 et 10 s")
    return args


def main() -> int:
    args = lire_arguments()
    os.makedirs(DOSSIER_BRUT, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)

    if args.sans_reprise:
        for p in (args.output, CHEMIN_ECHECS_DEFAUT):
            if os.path.exists(p):
                os.remove(p)

    deja_vus, reg_reussis, c_propres, c_plat = _charger_deja_traites(
        args.output, CHEMIN_ECHECS_DEFAUT
    )
    print(
        f"Reprise : propres={c_propres}, plateformes={c_plat} déjà collectés."
    )

    print("Chargement des listes sources (cache dans data/brut/)...")
    legitimes, meta_leg = charger_domaines_legitimes(
        limite_brute=max(args.par_classe * 5, 10000)
    )
    phishings, meta_phish = charger_domaines_phishing(
        limite_propres=max(args.par_classe * 10, 20000),
        limite_plateformes=max(args.max_plateformes * 5, 2500),
    )
    meta_globale = {**meta_leg, **meta_phish, "date_collecte": date.today().isoformat()}
    _enregistrer_meta_sources(meta_globale)
    print(f"Métadonnées sources : {meta_globale}")
    print(f"Candidats préparés : {len(legitimes)} légitimes, {len(phishings)} phishing.")

    mode_csv = "a" if os.path.isfile(args.output) else "w"
    mode_ech = "a" if os.path.isfile(CHEMIN_ECHECS_DEFAUT) else "w"
    date_jour = date.today().isoformat()

    with (
        open(args.output, mode_csv, encoding="utf-8", newline="") as f_csv,
        open(CHEMIN_ECHECS_DEFAUT, mode_ech, encoding="utf-8", newline="") as f_ech,
    ):
        w_csv = csv.writer(f_csv)
        w_ech = csv.writer(f_ech)
        if mode_csv == "w":
            w_csv.writerow(COLONNES_DATASET)
        if mode_ech == "w":
            w_ech.writerow(["domaine", "source", "label", "raison"])

        print(f"\nCollecte classe 0 (légitimes propres, cible {args.par_classe})...")
        p0, pl0, n0, e0 = collecter_classe(
            legitimes, 0, args.par_classe, 0, c_propres[0], c_plat[0],
            deja_vus, reg_reussis, w_csv, f_csv, w_ech, f_ech,
            args.workers, args.timeout, date_jour,
        )

        print(f"\nCollecte classe 1 (phishing propres, cible {args.par_classe})...")
        p1, pl1, n1, e1 = collecter_classe(
            phishings, 1, args.par_classe, args.max_plateformes, c_propres[1], c_plat[1],
            deja_vus, reg_reussis, w_csv, f_csv, w_ech, f_ech,
            args.workers, args.timeout, date_jour,
        )

    print(f"\nSession terminée : +{n0} légitimes ({e0} échecs), +{n1} phishing ({e1} échecs)")
    _afficher_stats_dataset(args.output, CHEMIN_ECHECS_DEFAUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
