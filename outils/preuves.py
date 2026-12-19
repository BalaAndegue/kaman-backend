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


def main():
    p = argparse.ArgumentParser(prog="outils.preuves")
    p.add_argument("--donnees", type=Path, default=Path("donnees/donnees.db"))
    p.add_argument("--coffre", type=Path, default=Path(os.environ.get("KAMAN_COFFRE", Path.home() / ".kaman-coffre")) / "coffre.db")
    p.add_argument("--lots", type=Path, default=Path("donnees-soustraitant/lots.jsonl"))
    p.add_argument("--capture", type=Path)
    p.add_argument("--mots", nargs="*", default=[], help="valeurs saisies pendant la démonstration")
    a = p.parse_args()
    identifiantes = {v for x in personnes() for k, v in x["valeurs"].items() if k in ("nom", "contact", "numero_etudiant")}
    identifiantes |= set(a.mots)
    toutes = identifiantes | {v for x in personnes() for v in x["valeurs"].values()}
    echecs = 0

    def controle(titre, octets, valeurs):
        nonlocal echecs
        vus = chercher(octets, valeurs)
        echecs += bool(vus)
        print(f"{'ÉCHEC' if vus else 'OK   '}  {titre} : {len(vus)} valeur lisible sur {len(valeurs)} recherchées"
              + (f" ({', '.join(vus[:3])}…)" if vus else ""))

    temoin = json.dumps([x["valeurs"] for x in personnes()], ensure_ascii=False).encode()
    n = len(chercher(temoin, toutes - set(a.mots)))
    print(f"Témoin : dans un fichier non chiffré, la même recherche retrouve {n} valeurs sur {len(toutes - set(a.mots))}.\n")
    if not a.donnees.is_file():
        sys.exit(f"Base absente : {a.donnees}. Lancez d'abord : python3 -m kaman --demo")
    base = a.donnees.read_bytes()
    controle("Au repos, base métier", base, toutes)
    if a.coffre.is_file():
        controle("Au repos, coffre (clés, journal)", a.coffre.read_bytes(), identifiantes)
    if a.lots.is_file():
        lots = a.lots.read_bytes()
        controle("Chez le sous-traitant", lots, identifiantes)
        c = sqlite3.connect(f"file:{a.donnees}?mode=ro", uri=True)
        controle("Chez le sous-traitant, pseudonymes", lots, {l[0] for l in c.execute("SELECT DISTINCT pseudonyme FROM dossiers")})
        c.close()
        petits = [v for l in lots.decode().splitlines() for t in json.loads(l)["tableaux"].values()
                  for v in t["effectifs"].values() if v < 5]
        echecs += bool(petits)
        print(f"{'ÉCHEC' if petits else 'OK   '}  Chez le sous-traitant, groupes de moins de 5 personnes : {len(petits)}")
    else:
        print("-      Sous-traitant : aucun lot reçu pour l'instant")
    if a.capture:
        controle("Sur le réseau (capture)", a.capture.read_bytes(), toutes)
    sys.exit(1 if echecs else 0)


if __name__ == "__main__":
    main()
