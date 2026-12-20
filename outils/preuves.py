"""Preuves : cherche les données des 550 personnes fictives partout où elles ne doivent pas être lisibles.

    python3 -m outils.preuves                       après un lancement avec --demo
    python3 -m outils.preuves --capture capture.pcap --mots Amina 699112233
"""
import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from kaman.demo import personnes


def chercher(octets: bytes, valeurs) -> list:
    return [v for v in valeurs if v.encode() in octets]


def verifier(donnees: Path, coffre: Path, lots: Path, capture: Path | None = None, mots=()) -> list:
    """Renvoie une liste de contrôles : titre, valeurs lisibles trouvées, nombre de valeurs recherchées."""
    gens = personnes()
    identifiantes = {v for x in gens for k, v in x["valeurs"].items() if k in ("nom", "contact", "numero_etudiant")}
    identifiantes |= set(mots)
    toutes = identifiantes | {v for x in gens for v in x["valeurs"].values()}
    r = []

    def controle(titre, octets, valeurs):
        r.append({"titre": titre, "lisibles": chercher(octets, valeurs), "recherchees": len(valeurs)})

    if donnees.is_file():
        controle("Au repos, base métier", donnees.read_bytes(), toutes)
    if coffre.is_file():
        controle("Au repos, coffre (clés, journal)", coffre.read_bytes(), identifiantes)
    if lots.is_file():
        octets = lots.read_bytes()
        controle("Chez le sous-traitant, identités", octets, identifiantes)
        if donnees.is_file():
            c = sqlite3.connect(f"file:{donnees}?mode=ro", uri=True, timeout=5)
            controle("Chez le sous-traitant, pseudonymes", octets, {l[0] for l in c.execute("SELECT DISTINCT pseudonyme FROM dossiers")})
            c.close()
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
    p.add_argument("--donnees", type=Path, default=Path("donnees/donnees.db"))
    p.add_argument("--coffre", type=Path, default=Path(os.environ.get("KAMAN_COFFRE", Path.home() / ".kaman-coffre")) / "coffre.db")
    p.add_argument("--lots", type=Path, default=Path("donnees-soustraitant/lots.jsonl"))
    p.add_argument("--capture", type=Path)
    p.add_argument("--mots", nargs="*", default=[], help="valeurs saisies pendant la démonstration")
    a = p.parse_args()
    if not a.donnees.is_file():
        sys.exit(f"Base absente : {a.donnees}. Lancez d'abord : python3 -m kaman --demo")
    n, total = temoin()
    print(f"Témoin : dans un fichier non chiffré, la même recherche retrouve {n} valeurs sur {total}.\n")
    controles = verifier(a.donnees, a.coffre, a.lots, a.capture, a.mots)
    for x in controles:
        vus = x["lisibles"]
        print(f"{'ÉCHEC' if vus else 'OK   '}  {x['titre']} : {len(vus)} sur {x['recherchees']}"
              + (f" ({', '.join(vus[:3])}…)" if vus else ""))
    sys.exit(any(x["lisibles"] for x in controles))


if __name__ == "__main__":
    main()
