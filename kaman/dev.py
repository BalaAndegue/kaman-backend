"""Lancement de développement : la configuration hébergée (Vercel), reproduite sur ce poste.

    python -m kaman.dev        API sur http://127.0.0.1:8000, à côté de « npm run dev » (interface sur :5173)

Secrets et CA de développement dans ~/.kaman-dev (créés au premier lancement), base : conteneur local.
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

import uvicorn

from .garnir import lire_env


def main():
    p = argparse.ArgumentParser(prog="kaman.dev")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--base", default=os.environ.get("DATABASE_URL", "postgresql://kaman:kaman-local@127.0.0.1:5433/kaman"))
    p.add_argument("--dossier", type=Path, default=Path.home() / ".kaman-dev")
    p.add_argument("--reinitialiser", action="store_true")
    a = p.parse_args()
    a.dossier.mkdir(parents=True, exist_ok=True, mode=0o700)
    env = a.dossier / "env"
    if not env.exists():
        subprocess.run([sys.executable, "-m", "outils.secrets", "--sortie", str(env), "--demo", "--ca", str(a.dossier / "ca"),
                        "--origine", "http://localhost:5173", "--api", f"http://127.0.0.1:{a.port}"], check=True)
    valeurs = {**lire_env(env), "DATABASE_URL": a.base, "KAMAN_DUREE_EXCEPTION": "60",
               "KAMAN_ORIGINES": "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173"}
    from .hebergement import creer_depuis_env
    if a.reinitialiser:
        from .app import Config, creer_app
        from .coffre import Coffre
        app = creer_app(Config(base=a.base, coffre=Coffre.depuis_env(valeurs)))
        app.state.base.vider()
        app.state.base.fermer()
    app = creer_depuis_env(valeurs)
    print(f"API de développement : http://127.0.0.1:{a.port}  (comptes : amina, paul, sophie, daniel, ines… / demo-kaman-2026)", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
