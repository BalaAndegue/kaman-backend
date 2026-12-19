"""Lancement : python3 -m kaman --demo            (HTTPS, interface comprise)
            python3 -m kaman --demo --http     (HTTP : seul le canal Kaman est accepté)
"""
import argparse
import os
import time
from pathlib import Path

import uvicorn

from .app import creer_app
from .ca import Autorite
from .canal import CanalServeur, ClientServeur
from .demo import MOT_DE_PASSE, garnir
from .ia import Modele
from .soustraitant import NOM as NOM_SOUSTRAITANT
from .soustraitant import NOM_SERVEUR


def trouver_interface():
    """Cherche le dossier public/ du frontend, cloné à côté de ce dépôt."""
    parent = Path(__file__).resolve().parents[2]
    return next((d for n in ("frontend", "kaman-frontend") if (d := parent / n / "public").is_dir()), None)


def main():
    p = argparse.ArgumentParser(prog="kaman")
    p.add_argument("--demo", action="store_true", help="comptes fictifs et page d'attaques simulées")
    p.add_argument("--reinitialiser", action="store_true", help="efface les données de démonstration avant de lancer")
    p.add_argument("--http", action="store_true", help="réseau sans TLS : n'accepte que le canal Kaman")
    p.add_argument("--hote", default="127.0.0.1", help="0.0.0.0 pour être joignable depuis le réseau local")
    p.add_argument("--nom-hote", action="append", default=[], help="adresse ou nom à inscrire dans le certificat")
    p.add_argument("--port", type=int, help="8443 en HTTPS, 8080 en HTTP par défaut")
    p.add_argument("--duree-exception", type=int, default=300, help="durée d'un accès exceptionnel, en secondes")
    p.add_argument("--sous-traitant", metavar="URL", help="ex. http://localhost:8600 ou https://localhost:8600")
    p.add_argument("--ia", default="http://localhost:8090", metavar="URL", help="modèle local (Ollama : http://localhost:11434)")
    p.add_argument("--ia-modele", default="local", help="nom du modèle, requis par Ollama")
    p.add_argument("--donnees", type=Path, default=Path("donnees"))
    p.add_argument("--coffre", type=Path, default=Path(os.environ.get("KAMAN_COFFRE", Path.home() / ".kaman-coffre")))
    p.add_argument("--ca", type=Path, default=Path.home() / ".kaman-ca")
    p.add_argument("--interface", type=Path, default=trouver_interface(), help="dossier public/ du frontend")
    a = p.parse_args()
    port = a.port or (8080 if a.http else 8443)
    if a.interface and not (a.interface / "index.html").is_file():
        p.error(f"pas d'index.html dans {a.interface}")
    if a.reinitialiser:
        if not a.demo:
            p.error("--reinitialiser n'est permis qu'avec --demo")
        for f in (a.donnees / "donnees.db", a.coffre / "coffre.db"):
            f.unlink(missing_ok=True)
    try:
        modele = Modele(a.ia, a.ia_modele)
    except ValueError as e:
        p.error(str(e))
    hotes = sorted({"localhost", "127.0.0.1", *a.nom_hote} | ({a.hote} - {"0.0.0.0"}))
    identite = Autorite(a.ca).identite(a.coffre, NOM_SERVEUR, hotes)
    soustraitant = ClientServeur(a.sous_traitant, identite, NOM_SOUSTRAITANT) if a.sous_traitant else None
    app = creer_app(a.donnees, a.coffre, a.demo, a.duree_exception, None if a.http else a.interface, modele, soustraitant)
    if a.demo:
        garnir(app, int(time.time()), volume=True)
        print(f"Comptes : amina, joseph, paul, claire, sophie, daniel, esther / mot de passe : {MOT_DE_PASSE}")
    print("Agent IA : " + ("modèle local" if modele.disponible() else "règles seules (modèle local absent)"))
    if soustraitant:
        print(f"Sous-traitant : {soustraitant.protection}")
    if a.http:
        print(f"HTTP, canal Kaman exigé. Lancer l'application cliente : python3 client.py --serveur http://localhost:{port}", flush=True)
        tls = {}
    else:
        if not a.interface:
            print("Interface introuvable : seule l'API est servie. Clonez kaman-frontend à côté de ce dossier.")
        print(f"Ouvrir https://localhost:{port}", flush=True)
        tls = {"ssl_certfile": identite.chemin_cert, "ssl_keyfile": identite.chemin_cle}
    uvicorn.run(CanalServeur(app, identite), host=a.hote, port=port, log_level="warning", proxy_headers=False, **tls)


if __name__ == "__main__":
    main()
