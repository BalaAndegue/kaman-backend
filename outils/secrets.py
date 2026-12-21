"""Produit les variables secrètes d'un déploiement hébergé (Vercel), dans un fichier jamais versionné.

    python -m outils.secrets --sortie .env.production --origine https://kaman.vercel.app \\
        --api https://kaman-api.vercel.app

La clé privée de la CA reste dans --ca (sur ce poste) : seul le certificat racine part chez l'hébergeur.
Les mêmes clés servent à garnir la base de démonstration depuis ce poste (python -m kaman.garnir).
"""
import argparse
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from kaman.ca import Autorite, pem_prive
from kaman.soustraitant import NOM, NOM_SERVEUR


def _une_ligne(pem: bytes | str) -> str:
    texte = pem.decode() if isinstance(pem, bytes) else pem
    return texte.strip().replace("\n", "\\n")


def main():
    p = argparse.ArgumentParser(prog="outils.secrets")
    p.add_argument("--sortie", type=Path, default=Path(".env.production"))
    p.add_argument("--origine", required=True, help="adresse de l'interface, ex. https://kaman.vercel.app")
    p.add_argument("--api", required=True, help="adresse de l'API, ex. https://kaman-api.vercel.app")
    p.add_argument("--ca", type=Path, default=Path.home() / ".kaman-ca-hebergement")
    p.add_argument("--demo", action="store_true", help="comptes fictifs et attaques simulées")
    a = p.parse_args()
    if a.sortie.exists():
        p.error(f"{a.sortie} existe déjà : on n'écrase jamais des clés en service")
    ca = Autorite(a.ca)
    hote = a.api.split("//", 1)[-1].split("/", 1)[0]
    identites = {}
    for prefixe, nom in (("SERVEUR", NOM_SERVEUR), ("SOUSTRAITANT", NOM)):
        cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = ca.emettre(nom, cle.public_key(), hotes=(hote,), jours=365)
        identites[prefixe] = (pem_prive(cle), cert.public_bytes(serialization.Encoding.PEM))
    coffre = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    valeurs = {
        "KAMAN_CLE_COFFRE": _une_ligne(pem_prive(coffre)),
        "KAMAN_SECRET": secrets.token_hex(32),
        "KAMAN_DEMO": "1" if a.demo else "0",
        "KAMAN_ORIGINES": a.origine.rstrip("/"),
        "KAMAN_CA_RACINE": _une_ligne(ca.chemin_racine.read_text()),
        "KAMAN_SERVEUR_CLE": _une_ligne(identites["SERVEUR"][0]),
        "KAMAN_SERVEUR_CERT": _une_ligne(identites["SERVEUR"][1]),
        "KAMAN_SOUSTRAITANT_CLE": _une_ligne(identites["SOUSTRAITANT"][0]),
        "KAMAN_SOUSTRAITANT_CERT": _une_ligne(identites["SOUSTRAITANT"][1]),
        "KAMAN_SOUSTRAITANT_URL": a.api.rstrip("/") + "/soustraitant",
        "CRON_SECRET": secrets.token_urlsafe(32),
    }
    a.sortie.touch(mode=0o600)
    a.sortie.write_text("".join(f'{k}="{v}"\n' for k, v in valeurs.items()), encoding="utf-8")
    print(f"{len(valeurs)} variables écrites dans {a.sortie} (droits 600). La clé de la CA reste dans {a.ca}.")


if __name__ == "__main__":
    main()
