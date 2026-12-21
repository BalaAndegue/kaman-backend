"""Garnit une base hébergée avec le jeu de démonstration, depuis ce poste, avec les clés du déploiement.

    python -m kaman.garnir --env .env.production --base "postgresql://…"   (adresse directe, non « pooled »)
"""
import argparse
import os
import time
from pathlib import Path

from .app import Config, creer_app
from .coffre import Coffre
from .demo import garnir


def lire_env(chemin: Path) -> dict:
    valeurs = {}
    for ligne in chemin.read_text(encoding="utf-8").splitlines():
        if "=" in ligne and not ligne.lstrip().startswith("#"):
            cle, valeur = ligne.split("=", 1)
            valeurs[cle.strip()] = valeur.strip().strip('"')
    return valeurs


def main():
    p = argparse.ArgumentParser(prog="kaman.garnir")
    p.add_argument("--env", type=Path, required=True)
    p.add_argument("--base", default=os.environ.get("DATABASE_URL_UNPOOLED") or os.environ.get("DATABASE_URL"))
    p.add_argument("--reinitialiser", action="store_true", help="vide d'abord toutes les tables")
    a = p.parse_args()
    if not a.base:
        p.error("adresse de la base manquante (--base ou DATABASE_URL_UNPOOLED)")
    app = creer_app(Config(base=a.base, coffre=Coffre.depuis_env(lire_env(a.env)), demo=True))
    if a.reinitialiser:
        app.state.base.vider()
    debut = time.monotonic()
    garnir(app, int(time.time()), volume=True)
    print(f"Base garnie en {time.monotonic() - debut:.1f} s")
    app.state.base.fermer()


if __name__ == "__main__":
    main()
