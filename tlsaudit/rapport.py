"""Génération de rapports d'audit aux formats CSV et HTML autonome."""
import csv
from datetime import datetime
import html
import re
from typing import Optional

from tlsaudit.ia import niveau_risque_score
from tlsaudit.resultat import ResultatAudit

COLONNES_CSV = [
    "domaine",
    "note",
    "score",
    "raisons",
    "tls_1_0",
    "tls_1_1",
    "tls_1_2",
    "tls_1_3",
    "suites_faibles",
    "emetteur",
    "date_debut",
    "date_fin",
    "jours_restants",
    "noms",
    "nom_correspond",
    "chaine_valide",
    "hsts_present",
    "hsts_duree_jours",
    "score_phishing",
    "erreur",
]

_MOTIF_PENALITE = re.compile(r"^-(\d+)\s*:\s*(.+)$")
_PREFIXES_DANGEREUX = ("=", "+", "-", "@", "\t", "\r", "\n")


def _neutraliser_cellule(valeur) -> str:
    """Formate une cellule CSV et neutralise les formules Excel sur le texte.

    Les nombres (int, float), y compris négatifs, restent inchangés sans apostrophe.
    """
    if valeur is None:
        return ""
    if isinstance(valeur, (int, float)) and not isinstance(valeur, bool):
        return str(valeur)
    texte = str(valeur)
    if texte and texte[0] in _PREFIXES_DANGEREUX:
        return "'" + texte
    return texte


def _formater_version(versions: dict, cle: str) -> str:
    """Traduit le statut d'une version TLS pour le CSV et le HTML."""
    if cle not in versions:
        return ""
    valeur = versions[cle]
    if valeur is True:
        return "accepté"
    if valeur is False:
        return "refusé"
    return "non testable"


def _formater_booleen(valeur: Optional[bool]) -> str:
    """Traduit un booléen optionnel en 'oui', 'non' ou chaîne vide."""
    if valeur is None:
        return ""
    return "oui" if valeur else "non"


def _formater_raison(raison: str) -> str:
    """Transforme '-20 : Texte' en 'Texte (-20)' pour éviter les '-' en début."""
    correspondance = _MOTIF_PENALITE.match(raison.strip())
    if correspondance:
        points, texte = correspondance.groups()
        return f"{texte} (-{points})"
    return raison


def _formater_raisons(raisons: list) -> str:
    """Joint toutes les raisons d'un audit par ' | '."""
    if not raisons:
        return ""
    return " | ".join(_formater_raison(r) for r in raisons)


def _classe_note(note: str) -> str:
    """Retourne la classe CSS correspondant à une note A-F ou N/A."""
    if note in ("A", "B", "C", "D", "E", "F"):
        return f"note-{note.lower()}"
    return "note-na"


def _domaine_affiche(resultat: ResultatAudit) -> str:
    """Retourne 'domaine:port' si le port diffère de 443, sinon 'domaine'."""
    port = getattr(resultat, "port", 443)
    return f"{resultat.domaine}:{port}" if port != 443 else resultat.domaine


def _probleme_principal(resultat: ResultatAudit) -> str:
    """Retourne le problème principal affiché dans le tableau récapitulatif."""
    if resultat.erreur:
        return resultat.erreur
    if resultat.raisons:
        return _formater_raison(resultat.raisons[0])
    return "Aucun problème détecté"


_CSS_RAPPORT = """
:root {
  --fond: #f8fafc;
  --carte: #ffffff;
  --bord: #e2e8f0;
  --texte: #0f172a;
  --secondaire: #475569;
  --bandeau-fond: #fef3c7;
  --bandeau-bord: #f59e0b;
  --bandeau-texte: #78350f;
}
@media (prefers-color-scheme: dark) {
  :root {
    --fond: #0f172a;
    --carte: #1e293b;
    --bord: #334155;
    --texte: #f1f5f9;
    --secondaire: #94a3b8;
    --bandeau-fond: #451a03;
    --bandeau-bord: #d97706;
    --bandeau-texte: #fde68a;
  }
}
* { box-sizing: border-box; }
body {
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--fond);
  color: var(--texte);
  margin: 0;
  padding: 2rem 1rem;
  line-height: 1.5;
}
.conteneur { max-width: 1100px; margin: 0 auto; }
h1 { margin: 0 0 0.25rem; font-size: 1.75rem; }
.meta { color: var(--secondaire); margin: 0 0 1.25rem; font-size: 0.9rem; }
.avertissement {
  background: var(--bandeau-fond);
  border: 1px solid var(--bandeau-bord);
  color: var(--bandeau-texte);
  padding: 0.9rem 1rem;
  border-radius: 0.6rem;
  margin-bottom: 1.5rem;
  font-size: 0.95rem;
}
.cartes {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 1rem;
  margin-bottom: 1.5rem;
}
.carte {
  background: var(--carte);
  border: 1px solid var(--bord);
  border-radius: 0.6rem;
  padding: 1rem;
}
.carte-libelle { font-size: 0.85rem; color: var(--secondaire); }
.carte-valeur { font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }
.tableau-enveloppe {
  overflow-x: auto;
  background: var(--carte);
  border: 1px solid var(--bord);
  border-radius: 0.6rem;
  margin-bottom: 1.5rem;
}
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td {
  padding: 0.7rem 0.85rem;
  border-bottom: 1px solid var(--bord);
  text-align: left;
  vertical-align: top;
}
th { font-weight: 600; color: var(--secondaire); font-size: 0.82rem; text-transform: uppercase; }
tr:last-child td { border-bottom: none; }
.badge {
  display: inline-block;
  min-width: 2rem;
  text-align: center;
  padding: 0.15rem 0.5rem;
  border-radius: 0.4rem;
  font-weight: 700;
  color: #ffffff;
}
.note-a { background: #16a34a; }
.note-b { background: #65a30d; }
.note-c { background: #d97706; }
.note-d { background: #ea580c; }
.note-e { background: #dc2626; }
.note-f { background: #991b1b; }
.note-na { background: #64748b; }
details {
  background: var(--carte);
  border: 1px solid var(--bord);
  border-radius: 0.6rem;
  margin-bottom: 0.85rem;
  padding: 0.85rem 1rem;
}
summary {
  cursor: pointer;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 0.75rem;
}
.grille-details {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 1rem;
  margin-top: 1rem;
}
.bloc {
  border: 1px solid var(--bord);
  border-radius: 0.5rem;
  padding: 0.8rem;
}
.bloc h3 { margin: 0 0 0.5rem; font-size: 0.95rem; }
.bloc ul { margin: 0; padding-left: 1.15rem; font-size: 0.88rem; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.erreur-texte { color: #ef4444; font-weight: 600; }
"""


class Rapport:
    """Exporte les résultats d'audit TLS aux formats CSV et HTML."""

    @staticmethod
    def generer_csv(resultats: list[ResultatAudit], chemin: str) -> None:
        """Écrit un fichier CSV compatible Excel (UTF-8 BOM, séparateur ';')."""
        with open(chemin, "w", encoding="utf-8-sig", newline="") as fichier:
            ecrivain = csv.writer(fichier, delimiter=";")
            ecrivain.writerow(COLONNES_CSV)
            for r in resultats:
                c = r.certificat
                h = r.hsts
                ligne = [
                    _domaine_affiche(r),
                    r.note,
                    r.score,
                    _formater_raisons(r.raisons),
                    _formater_version(r.versions_acceptees, "1.0"),
                    _formater_version(r.versions_acceptees, "1.1"),
                    _formater_version(r.versions_acceptees, "1.2"),
                    _formater_version(r.versions_acceptees, "1.3"),
                    ", ".join(r.suites_faibles) if r.suites_faibles else "",
                    c.emetteur if c is not None else "",
                    c.date_debut.strftime("%Y-%m-%d") if c is not None else "",
                    c.date_fin.strftime("%Y-%m-%d") if c is not None else "",
                    c.jours_restants() if c is not None else "",
                    ", ".join(c.noms) if c is not None else "",
                    _formater_booleen(c.nom_correspond(r.domaine)) if c is not None else "",
                    _formater_booleen(c.chaine_valide) if c is not None else "",
                    _formater_booleen(h.present) if h is not None else "",
                    (h.duree // 86400) if (h is not None and h.present) else "",
                    r.score_phishing if r.score_phishing is not None else "",
                    r.erreur,
                ]
                ecrivain.writerow([_neutraliser_cellule(val) for val in ligne])

    @staticmethod
    def generer_html(resultats: list[ResultatAudit], chemin: str) -> None:
        """Écrit une page HTML autonome, sans script ni ressource externe."""
        date_str = datetime.now().strftime("%d/%m/%Y %H:%M")
        nb_total = len(resultats)
        nb_a = sum(1 for r in resultats if r.note == "A")
        nb_f_na = sum(1 for r in resultats if r.note in ("F", "N/A"))

        lignes_tableau = []
        blocs_details = []
        for r in resultats:
            dom = html.escape(_domaine_affiche(r), quote=True)
            note_esc = html.escape(r.note or "N/A", quote=True)
            classe = _classe_note(r.note)
            risque = (
                f"{round(r.score_phishing * 100)} %"
                if r.score_phishing is not None
                else "—"
            )
            probleme = html.escape(_probleme_principal(r), quote=True)
            lignes_tableau.append(
                f"<tr>"
                f"<td class=\"mono\">{dom}</td>"
                f"<td><span class=\"badge {classe}\">{note_esc}</span></td>"
                f"<td>{r.score} / 100</td>"
                f"<td>{html.escape(risque, quote=True)}</td>"
                f"<td>{probleme}</td>"
                f"</tr>"
            )
            blocs_details.append(_construire_details_html(r))

        contenu = (
            "<!DOCTYPE html>\n"
            "<html lang=\"fr\">\n"
            "<head>\n"
            "<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "<title>Rapport TLS-Audit</title>\n"
            f"<style>{_CSS_RAPPORT}</style>\n"
            "</head>\n"
            "<body>\n"
            "<div class=\"conteneur\">\n"
            "<h1>Rapport TLS-Audit</h1>\n"
            f"<p class=\"meta\">Généré le {html.escape(date_str, quote=True)}</p>\n"
            "<div class=\"avertissement\">"
            "Usage responsable uniquement : n'auditez que les domaines dont vous "
            "êtes propriétaire ou pour lesquels vous disposez d'une autorisation. "
            "Lecture passive uniquement : aucune exploitation n'est réalisée."
            "</div>\n"
            "<div class=\"cartes\">\n"
            f"<div class=\"carte\"><div class=\"carte-libelle\">Domaines audités</div>"
            f"<div class=\"carte-valeur\">{nb_total}</div></div>\n"
            f"<div class=\"carte\"><div class=\"carte-libelle\">Notes A</div>"
            f"<div class=\"carte-valeur\">{nb_a}</div></div>\n"
            f"<div class=\"carte\"><div class=\"carte-libelle\">Notes F ou N/A</div>"
            f"<div class=\"carte-valeur\">{nb_f_na}</div></div>\n"
            "</div>\n"
            "<div class=\"tableau-enveloppe\">\n"
            "<table>\n"
            "<thead><tr>"
            "<th>Domaine</th><th>Note</th><th>Score</th>"
            "<th>Indice de ressemblance avec des certificats de phishing</th>"
            "<th>Problème principal</th>"
            "</tr></thead>\n"
            "<tbody>\n"
            + "\n".join(lignes_tableau)
            + "\n</tbody>\n</table>\n</div>\n"
            "<p class=\"meta\">Note IA : indice de ressemblance avec des certificats "
            "de phishing. Indice à faible fiabilité, pas une preuve.</p>\n"
            + "\n".join(blocs_details)
            + "\n</div>\n</body>\n</html>\n"
        )
        with open(chemin, "w", encoding="utf-8") as fichier:
            fichier.write(contenu)


def _construire_details_html(r: ResultatAudit) -> str:
    """Construit le bloc <details> complet d'un domaine avec échappement HTML."""
    esc = lambda valeur: html.escape(str(valeur), quote=True)
    dom = esc(_domaine_affiche(r))
    note_esc = esc(r.note or "N/A")
    classe = _classe_note(r.note)

    # 1. Versions TLS
    if r.versions_acceptees:
        items_versions = "".join(
            f"<li>TLS {esc(v)} : {esc(_formater_version(r.versions_acceptees, v) or 'non testé')}</li>"
            for v in ("1.0", "1.1", "1.2", "1.3")
        )
    else:
        items_versions = "<li>Non testé</li>"

    # 2. Suites faibles
    if r.suites_testees:
        items_suites = "".join(
            f"<li>{esc(nom)} : "
            f"{'accepté' if val is True else ('refusé' if val is False else 'non testable')}</li>"
            for nom, val in r.suites_testees.items()
        )
    elif r.suites_faibles:
        items_suites = f"<li>Suites acceptées : {esc(', '.join(r.suites_faibles))}</li>"
    else:
        items_suites = "<li>Aucune suite faible détectée ou non testé</li>"

    # 3. Certificat
    c = r.certificat
    if c is None:
        bloc_cert = "<li>Non analysé</li>"
    else:
        noms_str = ", ".join(c.noms) if c.noms else "—"
        chaine_str = "oui" if c.chaine_valide else f"non ({c.erreur_chaine})"
        bloc_cert = (
            f"<li>Émetteur : {esc(c.emetteur)}</li>"
            f"<li>Début : {esc(c.date_debut.strftime('%Y-%m-%d'))}</li>"
            f"<li>Fin : {esc(c.date_fin.strftime('%Y-%m-%d'))} "
            f"({c.jours_restants()} jours restants)</li>"
            f"<li>Noms : {esc(noms_str)}</li>"
            f"<li>Nom correspond : {'oui' if c.nom_correspond(r.domaine) else 'non'}</li>"
            f"<li>Chaîne valide : {esc(chaine_str)}</li>"
        )

    # 4. HSTS
    h = r.hsts
    if h is None:
        bloc_hsts = "<li>Non vérifié</li>"
    elif h.present:
        bloc_hsts = (
            f"<li>Présent : oui ({h.duree // 86400} jours)</li>"
            f"<li>includeSubDomains : {'oui' if h.include_sous_domaines else 'non'}</li>"
            f"<li>preload : {'oui' if h.preload else 'non'}</li>"
        )
    else:
        err_hsts = f"<li>Raison : {esc(h.erreur)}</li>" if h.erreur else ""
        bloc_hsts = f"<li>Présent : non</li>{err_hsts}"

    # 5. Note finale & avertissements
    raisons_html = "".join(
        f"<li>{esc(_formater_raison(raison))}</li>" for raison in r.raisons
    ) or "<li>—</li>"
    erreur_html = (
        f"<p class=\"erreur-texte\">Erreur : {esc(r.erreur)}</p>" if r.erreur else ""
    )
    avert_html = ""
    if r.avertissements:
        items_av = "".join(f"<li>{esc(av)}</li>" for av in r.avertissements)
        avert_html = f"<div class=\"bloc\"><h3>Avertissements</h3><ul>{items_av}</ul></div>"

    if r.score_phishing is not None:
        niveau = niveau_risque_score(r.score_phishing)
        bloc_ia = (
            "<div class=\"bloc\"><h3>6. Indice de ressemblance avec des certificats de phishing</h3>"
            f"<ul><li>Score : {round(r.score_phishing * 100)} % ({esc(niveau or '')})</li>"
            "<li>Indice à faible fiabilité, pas une preuve.</li></ul></div>\n"
        )
    else:
        bloc_ia = ""

    return (
        "<details>\n"
        f"<summary><span class=\"badge {classe}\">{note_esc}</span>"
        f"<span class=\"mono\">{dom}</span>"
        f"<span>({r.score} / 100)</span></summary>\n"
        f"{erreur_html}"
        "<div class=\"grille-details\">\n"
        f"<div class=\"bloc\"><h3>1. Versions TLS</h3><ul>{items_versions}</ul></div>\n"
        f"<div class=\"bloc\"><h3>2. Suites faibles</h3><ul>{items_suites}</ul></div>\n"
        f"<div class=\"bloc\"><h3>3. Certificat</h3><ul>{bloc_cert}</ul></div>\n"
        f"<div class=\"bloc\"><h3>4. HSTS</h3><ul>{bloc_hsts}</ul></div>\n"
        f"<div class=\"bloc\"><h3>5. Note finale ({note_esc} - {r.score}/100)</h3>"
        f"<ul>{raisons_html}</ul></div>\n"
        f"{bloc_ia}"
        f"{avert_html}"
        "</div>\n</details>"
    )
