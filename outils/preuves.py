"""Preuves : cherche les données des 550 personnes fictives partout où elles ne doivent pas être lisibles.

    python3 -m outils.preuves --base postgresql://…            après un lancement avec --demo
    python3 -m outils.preuves --base … --capture capture.pcap --mots Amina 699112233

La base est lue comme la lirait un voleur : toutes les lignes, sans aucune clé.
"""
import argparse
import json
import os
import sys
from pathlib import Path

import psycopg

from kaman.demo import personnes

SCHEMAS = {"donnees": ("dossiers", "valeurs"),
           "coffre": ("comptes", "cles", "exceptions", "partages", "signalements", "journal", "tete", "lots")}


def copie(base: str, schema: str) -> bytes:
    """Contenu brut d'un schéma, tel qu'une copie volée le livrerait."""
    with psycopg.connect(base, prepare_threshold=None) as c:
        return json.dumps({t: c.execute(f"SELECT * FROM {schema}.{t}").fetchall() for t in SCHEMAS[schema]},
                          ensure_ascii=False, default=str).encode()


def pseudonymes(base: str) -> set:
    with psycopg.connect(base, prepare_threshold=None) as c:
        return {l[0] for l in c.execute("SELECT DISTINCT pseudonyme FROM donnees.dossiers")}


def chercher(octets: bytes, valeurs) -> list:
    return [v for v in valeurs if v.encode() in octets]


def verifier(base: str, lots: Path, capture: Path | None = None, mots=()) -> list:
    """Renvoie une liste de contrôles : titre, valeurs lisibles trouvées, nombre de valeurs recherchées."""
    gens = personnes()
    identifiantes = {v for x in gens for k, v in x["valeurs"].items() if k in ("nom", "contact", "numero_etudiant")}
    identifiantes |= set(mots)
    toutes = identifiantes | {v for x in gens for v in x["valeurs"].values()}
    r = []

    def controle(titre, octets, valeurs):
        r.append({"titre": titre, "lisibles": chercher(octets, valeurs), "recherchees": len(valeurs)})

    controle("Au repos, base métier", copie(base, "donnees"), toutes)
    controle("Au repos, schéma du coffre (clés scellées, comptes, journal)", copie(base, "coffre"), identifiantes)
    if lots.is_file():
        octets = lots.read_bytes()
        controle("Chez le sous-traitant, identités", octets, identifiantes)
        controle("Chez le sous-traitant, pseudonymes", octets, pseudonymes(base))
        effectifs = [v for l in octets.decode().splitlines() for t in json.loads(l)["tableaux"].values() for v in t["effectifs"].values()]
        r.append({"titre": "Chez le sous-traitant, groupes de moins de 5 personnes",
                  "lisibles": [str(v) for v in effectifs if v < 5], "recherchees": len(effectifs)})
    if capture and capture.is_file():
        controle("Sur le réseau (capture)", capture.read_bytes(), toutes)
    return r


def temoin() -> tuple:
    """La même recherche dans les mêmes données, non chiffrées : elle doit tout retrouver."""
    toutes = {v for x in personnes() for v in x["valeurs"].values()}
    return len(chercher(json.dumps([x["valeurs"] for x in personnes()], ensure_ascii=False).encode(), toutes)), len(toutes)


def main():
    p = argparse.ArgumentParser(prog="outils.preuves")
    p.add_argument("--base", default=os.environ.get("DATABASE_URL", "postgresql://kaman:kaman-local@127.0.0.1:5433/kaman_local"))
    p.add_argument("--lots", type=Path, default=Path("donnees-soustraitant/lots.jsonl"))
    p.add_argument("--capture", type=Path)
    p.add_argument("--mots", nargs="*", default=[], help="valeurs saisies pendant la démonstration")
    a = p.parse_args()
    try:
        psycopg.connect(a.base).close()
    except psycopg.OperationalError:
        sys.exit(f"Base injoignable : {a.base}. Lancez d'abord : python3 -m kaman --demo")
    n, total = temoin()
    print(f"Témoin : dans un fichier non chiffré, la même recherche retrouve {n} valeurs sur {total}.\n")
    controles = verifier(a.base, a.lots, a.capture, a.mots)
    for x in controles:
        vus = x["lisibles"]
        print(f"{'ÉCHEC' if vus else 'OK   '}  {x['titre']} : {len(vus)} sur {x['recherchees']}"
              + (f" ({', '.join(vus[:3])}…)" if vus else ""))
    sys.exit(any(x["lisibles"] for x in controles))


if __name__ == "__main__":
    main()
