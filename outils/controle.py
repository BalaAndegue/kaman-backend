"""Poste de contrôle (Streamlit) : le second écran, face au jury. Il montre la vue de l'extérieur :
l'espion sur le réseau, le voleur de la base, le sous-traitant, et les contrôles automatiques.

Il ne lit que des fichiers et n'a aucune clé. L'interface des usagers, elle, n'est pas en Streamlit :
Streamlit calcule côté serveur, les données déchiffrées y passeraient.

    pip install -r requirements-controle.txt
    streamlit run outils/controle.py
"""
import argparse
import base64
import html
import json
import math
import os
import psycopg
import sys
import time
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from outils.preuves import copie, temoin, verifier  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--base", default=os.environ.get("DATABASE_URL", "postgresql://kaman:kaman-local@127.0.0.1:5433/kaman_local"))
p.add_argument("--lots", type=Path, default=Path("donnees-soustraitant/lots.jsonl"))
p.add_argument("--suivi", type=Path, nargs="*", default=[Path("suivi-client.jsonl"), Path("suivi-serveurs.jsonl")])
p.add_argument("--capture", type=Path, default=Path("capture.pcap"))
A = p.parse_args()

INDIGO, NUIT, BLEU, BLANC, OR, ROUGE = "#1c2a78", "#131c55", "#3345a8", "#f4f5fb", "#f2b233", "#b32c1c"
# Les mêmes motifs ndop que l'interface (frontend/public/tissu.js), en SVG, dans un carré de 20.
MOTIFS = [
    '<path d="M10 2L18 10 10 18 2 10z"/>', '<path d="M10 3L17 10 10 17 3 10z" fill="none" stroke-width="2"/><path d="M10 7l3 3-3 3-3-3z"/>',
    '<path d="M2 2h16l-8 8zM2 18h16l-8-8z"/>', '<path d="M2 2l8 8-8 8zM18 2l-8 8 8 8z"/>', '<path d="M8 2h4v6h6v4h-6v6H8v-6H2V8h6z"/>',
    '<path d="M3 3l14 14M17 3L3 17" stroke-width="3"/>',
    "".join(f'<circle cx="{x}" cy="{y}" r="1.6"/>' for x in (5, 10, 15) for y in (5, 10, 15)),
    '<circle cx="10" cy="10" r="6.5" fill="none" stroke-width="2"/><circle cx="10" cy="10" r="2.6"/>',
    '<path d="M2 8l4-4 4 4 4-4 4 4M2 13l4-4 4 4 4-4 4 4M2 18l4-4 4 4 4-4 4 4" fill="none" stroke-width="1.7"/>',
    '<path d="M3 3h14v14H3z" fill="none" stroke-width="1.8"/><path d="M6.500 6.500h7v7h-7z"/>', '<path d="M2 2h16L2 18z"/>',
    '<path d="M3 2h2.600v16H3zM7.600 2h2.600v16H7.600zM12.400 2H15v16h-2.600z"/>', '<path d="M10 1l2 7 7 2-7 2-2 7-2-7-7-2 7-2z"/>',
    '<path d="M3 8l7-5 7 5M3 13l7-5 7 5M3 18l7-5 7 5" fill="none" stroke-width="2"/>',
    '<path d="M6 2.600l3.400 3.400L6 9.400 2.600 6zM14 2.600L17.400 6 14 9.400 10.600 6zM6 10.600L9.400 14 6 17.400 2.600 14zM14 10.600l3.400 3.400-3.400 3.400-3.400-3.400z"/>',
    '<path d="M18 18H2L18 2z"/><circle cx="6" cy="6" r="2"/>',
]


def etoffe(octets: bytes, colonnes: int, lignes: int = 1, cote: int = 28) -> str:
    if not octets:
        return ""
    cases = []
    for i in range(colonnes * lignes):
        o = octets[i % len(octets)]
        ton = o >> 4
        fond = INDIGO if ton < 8 else NUIT if ton < 12 else BLEU if ton < 14 else BLANC
        encre = INDIGO if ton == 15 else NUIT if ton == 14 else OR if ton == 11 else BLANC
        cases.append(f'<g transform="translate({i % colonnes * 20} {i // colonnes * 20})" fill="{encre}" stroke="{encre}" stroke-width="0">'
                     f'<rect width="20.300" height="20.300" fill="{fond}" stroke="none"/>{MOTIFS[o & 15]}</g>')
    return (f'<svg viewBox="0 0 {colonnes * 20} {lignes * 20}" width="100%" style="display:block;max-width:{colonnes * cote}px" '
            f'role="img" aria-label="Octets chiffrés, dessinés">{"".join(cases)}</svg>')


def octets_de(texte: str) -> bytes:
    """Le chiffré contenu dans un message du canal, s'il y en a un."""
    try:
        d = json.loads(texte).get("d", "")
        return base64.b64decode(d)
    except (ValueError, AttributeError):
        debut = texte.rpartition('"d": "')[2] if '"d": "' in texte else texte.rpartition('"d":"')[2]
        debut = debut[:len(debut) // 4 * 4]
        try:
            return base64.b64decode(debut, validate=True) if '"d"' in texte else b""
        except ValueError:
            return b""


def lire_jsonl(chemin: Path, dernieres: int | None = None) -> list:
    if not chemin.is_file():
        return []
    r = []
    for l in chemin.read_text(encoding="utf-8").splitlines()[-dernieres if dernieres else 0:]:
        try:
            r.append(json.loads(l))
        except ValueError:  # ligne en cours d'écriture
            pass
    return r


def entropie(octets: bytes) -> float:
    """Bits par octet : 8 pour du hasard parfait, 4 à 5 pour du texte."""
    n = len(octets)
    return -sum(k / n * math.log2(k / n) for k in (octets.count(v) for v in set(octets))) if n else 0


st.set_page_config("Kaman, poste de contrôle", layout="wide", initial_sidebar_state="collapsed")
st.markdown(f"""<style>
.stApp {{ background:#eef0f9; color:#12173a; }} header[data-testid="stHeader"] {{ display:none; }}
.block-container {{ max-width:1320px; padding-top:2.5rem; }}
.stTabs [data-baseweb="tab"] p {{ font-size:1.15rem; font-weight:600; }}
.ligne {{ background:#fff; border-radius:10px; padding:14px 18px; margin:0 0 10px; }} .ligne.lu {{ background:#fde9e5; }}
.ligne code {{ background:none; color:#525a82; font-size:.95rem; overflow-wrap:anywhere; }} .ligne.lu code {{ color:{ROUGE}; font-weight:600; }}
.ligne b {{ margin-right:10px; }} .verdict {{ float:right; font-weight:700; color:#0d6b4f; }} .lu .verdict {{ color:{ROUGE}; }}
.gros {{ font-size:2.3rem; line-height:1.15; font-weight:750; letter-spacing:-.02em; margin:.3rem 0 1rem; }}
</style>""", unsafe_allow_html=True)
st.title("Poste de contrôle")
st.markdown("Ce que voient ceux qui ne devraient rien voir : l'espion, le voleur, le sous-traitant. Cet écran n'a aucune clé.")
reseau, voleur, prestataire, preuves = st.tabs(["L'espion du réseau", "Le voleur de la base", "Le sous-traitant", "Les preuves"])


def message(e: dict) -> str:
    lu, o = bool(e["lisible"]), octets_de(e["corps"])
    verdict = "LISIBLE : " + ", ".join(e["lisible"]) if lu else "illisible"
    heure = time.strftime("%H:%M:%S", time.localtime(e["t"]))
    return (f'<div class="ligne {"lu" if lu else ""}"><span class="verdict">{html.escape(verdict)}</span>'
            f'<b>{heure} {html.escape(e["liaison"])} {e["sens"]}</b>{e["octets"]} octets<br>'
            f'{etoffe(o, min(len(o), 40), 1, 24)}<code>{html.escape(e["corps"][:170] or e["entete"])}</code></div>')


with reseau:
    @st.fragment(run_every=2)
    def vue_reseau():
        evts = [e for s in A.suivi for e in lire_jsonl(s, 400)]
        if not evts:
            st.info("L'espion n'est pas lancé. Utilisez demo.sh, ou outils.espion avec l'option --suivi.")
            return
        reels = sorted((e for e in evts if not e["temoin"]), key=lambda e: -e["t"])
        lus = sum(bool(e["lisible"]) for e in reels)
        st.markdown(f'<div class="gros">{len(reels)} messages captés, {lus} lisible{"s" if lus > 1 else ""}</div>', unsafe_allow_html=True)
        st.markdown("**Témoin : le même envoi sans notre protection**")
        st.markdown("".join(message(e) for e in evts if e["temoin"] and e["sens"] == "→"), unsafe_allow_html=True)
        st.markdown("**Trafic réel, le plus récent d'abord**")
        st.markdown("".join(message(e) for e in reels[:8]) or "Utilisez l'application : les messages apparaîtront ici.", unsafe_allow_html=True)
    vue_reseau()

with voleur:
    @st.fragment(run_every=5)
    def vue_voleur():
        try:
            octets = copie(A.base, "donnees") + copie(A.base, "coffre")
            with psycopg.connect(A.base, prepare_threshold=None) as c:
                n = c.execute("SELECT COUNT(*) FROM donnees.dossiers").fetchone()[0]
                lignes = c.execute("""SELECT d.pseudonyme, d.service, v.champ, v.chiffre FROM donnees.valeurs v
                                      JOIN donnees.dossiers d ON d.id = v.dossier_id
                                      ORDER BY d.cree_le DESC, v.champ LIMIT 10""").fetchall()
                tout = b"".join(base64.b64decode(l[0]) for l in c.execute("SELECT chiffre FROM donnees.valeurs"))
        except psycopg.OperationalError:
            st.info(f"Base injoignable : {A.base}")
            return
        st.markdown(f'<div class="gros">{n} dossiers volés, aucun ouvert</div>', unsafe_allow_html=True)
        mot = st.text_input("Chercher une valeur dans le fichier volé", placeholder="Amina Exemple")
        if mot.strip():
            k = octets.lower().count(mot.strip().lower().encode())
            (st.error if k else st.success)(f"« {mot.strip()} » : {k} occurrence(s) dans {len(octets):,} octets".replace(",", " "))
        st.markdown(f"Désordre des valeurs chiffrées : **{entropie(tout):.2f} bits par octet** sur 8. Un texte français en fait 4 à 5.".replace(".", ",", 1))
        st.markdown("".join(f'<div class="ligne"><b>{html.escape(p_)}</b>{html.escape(s)}, {html.escape(ch)}<br>'
                            f'{etoffe(base64.b64decode(v), min(len(base64.b64decode(v)), 40), 1, 24)}<code>{html.escape(v)}</code></div>'
                            for p_, s, ch, v in lignes), unsafe_allow_html=True)
        st.caption("Le voleur voit encore les pseudonymes, les services, les statuts, les dates et le nom des champs.")
    vue_voleur()

with prestataire:
    @st.fragment(run_every=3)
    def vue_prestataire():
        lots = lire_jsonl(A.lots)
        if not lots:
            st.info("Aucun lot reçu. Connectez-vous comme sophie, onglet « Sous-traitant », puis « Envoyer ».")
            return
        lot = lots[-1]
        st.markdown(f'<div class="gros">{len(lots)} lot{"s" if len(lots) > 1 else ""} reçu{"s" if len(lots) > 1 else ""}, '
                    f'zéro personne identifiable</div>', unsafe_allow_html=True)
        st.markdown(f"Dernier envoi à {time.strftime('%H:%M:%S', time.localtime(lot['recu_le']))}. "
                    f"Groupes de moins de {lot['seuil']} personnes retirés, effectifs arrondis au multiple de {lot['arrondi']} inférieur.")
        colonnes = st.columns(2)
        for i, (nom, t) in enumerate(lot["tableaux"].items()):
            if not t["effectifs"]:
                continue
            d = pd.DataFrame({"Catégorie": list(t["effectifs"]), "Personnes": list(t["effectifs"].values())})
            axe = alt.Y("Catégorie:N", sort=None if nom == "Mois de dépôt" else "-x", title=None, axis=alt.Axis(labelLimit=240))
            b = alt.Chart(d).encode(x=alt.X("Personnes:Q", title=None, axis=None, scale=alt.Scale(domain=[0, int(d["Personnes"].max() * 1.15)])), y=axe, tooltip=["Catégorie", "Personnes"])
            g = (b.mark_bar(color=INDIGO, cornerRadiusEnd=4, size=20) + b.mark_text(align="left", dx=6, fontSize=15, color="#12173a")
                 .encode(text="Personnes:Q")).properties(height=34 * len(d) + 10)
            with colonnes[i % 2]:
                st.subheader(nom)
                st.altair_chart(g.configure_axis(labelFontSize=15, domain=False, ticks=False, labelColor="#12173a").configure_view(stroke=None),
                                use_container_width=True)
                if t["categories_retirees"]:
                    st.caption("Une catégorie trop rare a été retirée.")
        with st.expander("Le fichier exact que détient le sous-traitant"):
            st.json(lot)
    vue_prestataire()

with preuves:
    st.markdown("On cherche les données des 550 personnes fictives partout où elles ne doivent pas être lisibles.")
    mots = st.text_input("Ajouter des valeurs saisies pendant la démonstration, séparées par des virgules", "Amina Exemple, 600 11 22 33")
    if st.button("Lancer les contrôles", type="primary"):
        n, total = temoin()
        st.markdown(f"**Témoin.** Dans un fichier non chiffré, la même recherche retrouve {n} valeurs sur {total} : la méthode fonctionne.")
        r = verifier(A.base, A.lots, A.capture, [m.strip() for m in mots.split(",") if m.strip()])
        st.markdown("".join(
            f'<div class="ligne {"lu" if x["lisibles"] else ""}"><span class="verdict">'
            f'{"ÉCHEC" if x["lisibles"] else "OK"}</span><b>{html.escape(x["titre"])}</b>'
            f'{len(x["lisibles"])} trouvée(s) sur {x["recherchees"]}</div>' for x in r), unsafe_allow_html=True)
