"""Point d'entrée hébergé (Vercel) : toute la configuration vient de variables d'environnement secrètes.

  DATABASE_URL              PostgreSQL (Neon : adresse « pooled »)
  KAMAN_CLE_COFFRE          clé privée RSA du coffre (PEM)          } jamais dans la base :
  KAMAN_SECRET              secret HMAC, 64 caractères hexadécimaux } voler la base ne suffit pas
  KAMAN_DEMO                1 : comptes fictifs, attaques simulées, remise à zéro
  KAMAN_ORIGINES            origines de l'interface, séparées par des virgules (https://kaman.vercel.app)
  KAMAN_DUREE_EXCEPTION     durée d'un accès validé par un superviseur, en secondes (300)
  KAMAN_CA_RACINE           certificat racine de la CA Kaman (PEM) ; sa clé privée reste hors ligne
  KAMAN_SERVEUR_CLE, KAMAN_SERVEUR_CERT                 identité du serveur
  KAMAN_SOUSTRAITANT_URL    adresse du sous-traitant (https://…/soustraitant)
  KAMAN_SOUSTRAITANT_CLE, KAMAN_SOUSTRAITANT_CERT       identité du sous-traitant hébergé à côté (démonstration)
  CRON_SECRET               jeton de la tâche nocturne (purge des dossiers échus, comptes expirés)

Les valeurs sont produites par : python -m outils.secrets
"""
import os
import time

from .app import Config, creer_app
from .ca import Identite
from .canal import ClientServeur
from .coffre import Coffre, lire_pem
from .demo import garnir
from .ia import Modele
from .soustraitant import NOM as NOM_SOUSTRAITANT
from .soustraitant import StockagePostgres, creer_soustraitant_app


def _identite(env, prefixe: str) -> Identite:
    return Identite.depuis_textes(lire_pem(env[f"KAMAN_{prefixe}_CLE"]), lire_pem(env[f"KAMAN_{prefixe}_CERT"]),
                                  lire_pem(env["KAMAN_CA_RACINE"]))


def creer_depuis_env(env=os.environ):
    url = env.get("DATABASE_URL") or env.get("POSTGRES_URL")
    if not url:
        raise RuntimeError("variable d'environnement manquante : DATABASE_URL")
    demo = env.get("KAMAN_DEMO") == "1"
    soustraitant = None
    if env.get("KAMAN_SOUSTRAITANT_URL"):
        soustraitant = ClientServeur(env["KAMAN_SOUSTRAITANT_URL"], _identite(env, "SERVEUR"), NOM_SOUSTRAITANT,
                                     mode="enveloppe")
    app = creer_app(Config(
        base=url, coffre=Coffre.depuis_env(env), demo=demo, modele=Modele.absent(), soustraitant=soustraitant,
        duree_exception=int(env.get("KAMAN_DUREE_EXCEPTION", "300")), hebergement="vercel",
        secret_taches=env.get("CRON_SECRET"),
        origines=tuple(o.strip().rstrip("/") for o in env.get("KAMAN_ORIGINES", "").split(",") if o.strip())))
    if env.get("KAMAN_SOUSTRAITANT_CLE"):
        lots = StockagePostgres(app.state.base.pool)
        app.mount("/soustraitant", creer_soustraitant_app(lots, _identite(env, "SOUSTRAITANT")))
        app.state.config.lots_soustraitant = lots
    if demo:
        garnir(app, int(time.time()), volume=True)  # sans effet si la base contient déjà des comptes
    return app
