"""Anonymisation avant tout envoi au sous-traitant.

On ne transmet aucune ligne par personne, seulement des effectifs par catégorie :
- seules les rubriques à liste fermée déclarées dans la règle sont ouvertes par le coffre ;
- on compte des personnes distinctes ;
- une catégorie de moins de k personnes est retirée, sans dire combien elle en compte ;
- les effectifs sont arrondis au multiple de 5 inférieur, pour qu'une arrivée isolée ne se voie pas.
"""
import time
from collections import defaultdict

ARRONDI = 5


def _effectifs(groupes: dict, k: int) -> tuple[dict, bool]:
    gardes = {g: len(p) // ARRONDI * ARRONDI for g, p in sorted(groupes.items()) if len(p) >= k}
    return gardes, len(gardes) < len(groupes)


def anonymiser(c, cles, regle: dict, maintenant: int) -> dict:
    st = regle["sous_traitance"]
    k, personnes = st["seuil"], defaultdict(lambda: defaultdict(set))
    par_consentement = regle["base_juridique"]["type"] == "consentement"
    for d in c.execute("SELECT * FROM dossiers WHERE service = ? AND expire_le > ?",
                       (regle["service"], maintenant)).fetchall():
        if par_consentement and not d["consentement"]:
            continue
        personnes["Statut"][d["statut"]].add(d["pseudonyme"])
        personnes["Mois de dépôt"][time.strftime("%Y-%m", time.gmtime(d["cree_le"]))].add(d["pseudonyme"])
        for champ in st["champs"]:
            l = c.execute("""SELECT v.iv, v.chiffre, k.enveloppe FROM valeurs v JOIN coffre.cles k
                             USING(dossier_id, champ) WHERE dossier_id = ? AND champ = ?""", (d["id"], champ)).fetchone()
            valeur = cles.ouvrir_categorie(d["id"], champ, l, regle["champs"][champ]["choix"]) if l else None
            if valeur:
                personnes[regle["champs"][champ]["libelle"]][valeur].add(d["pseudonyme"])
    tableaux = {}
    for nom, groupes in personnes.items():
        effectifs, retire = _effectifs(groupes, k)
        tableaux[nom] = {"effectifs": effectifs, "categories_retirees": retire}
    return {"service": regle["service"], "finalite": st["finalite"], "seuil": k, "arrondi": ARRONDI,
            "tableaux": tableaux}
