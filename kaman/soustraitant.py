"""Serveur du sous-traitant (fictif) : il reçoit des statistiques anonymisées, rien d'autre.

Lancement : python3 -m kaman.soustraitant            (HTTP, protégé par le canal Kaman)
            python3 -m kaman.soustraitant --https     (TLS, certificat client exigé)
"""
import argparse
import json
import ssl
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .ca import Autorite
from .canal import CanalServeur

NOM = "kaman-soustraitant"
NOM_SERVEUR = "kaman-serveur"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Tableau(Strict):
    effectifs: dict[str, int] = Field(max_length=100)
    categories_retirees: bool


class Lot(Strict):
    """Forme imposée : il n'existe aucun champ où glisser une personne."""
    service: str = Field(max_length=40)
    finalite: str = Field(max_length=200)
    seuil: int = Field(ge=5)
    arrondi: int = Field(ge=5)
    tableaux: dict[str, Tableau] = Field(max_length=20)


def creer_soustraitant(dossier: Path, identite) -> CanalServeur:
    dossier.mkdir(parents=True, exist_ok=True)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/lots")
    def recevoir(lot: Lot):
        if any(n < lot.seuil for t in lot.tableaux.values() for n in t.effectifs.values()):
            return JSONResponse({"erreur": "Effectif sous le seuil : lot refusé"}, 422)
        with (dossier / "lots.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps({"recu_le": int(time.time()), **lot.model_dump()}, ensure_ascii=False) + "\n")
        principaux = {nom: max(t.effectifs, key=t.effectifs.get) for nom, t in lot.tableaux.items() if t.effectifs}
        return {"recu": True, "principaux": principaux}

    return CanalServeur(app, identite, pairs_autorises={NOM_SERVEUR})


def main():
    p = argparse.ArgumentParser(prog="kaman.soustraitant")
    p.add_argument("--https", action="store_true")
    p.add_argument("--hote", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8600)
    p.add_argument("--donnees", type=Path, default=Path("donnees-soustraitant"))
    p.add_argument("--ca", type=Path, default=Path.home() / ".kaman-ca")
    p.add_argument("--identite", type=Path, default=Path.home() / ".kaman-soustraitant")
    a = p.parse_args()
    hotes = {"localhost", "127.0.0.1"} | ({a.hote} - {"0.0.0.0"})
    ident = Autorite(a.ca).identite(a.identite, NOM, sorted(hotes))
    tls = {"ssl_certfile": ident.chemin_cert, "ssl_keyfile": ident.chemin_cle, "ssl_ca_certs": str(ident.chemin_racine),
           "ssl_cert_reqs": ssl.CERT_REQUIRED} if a.https else {}
    print(f"Sous-traitant : {'https' if a.https else 'http'}://localhost:{a.port}", flush=True)
    uvicorn.run(creer_soustraitant(a.donnees, ident), host=a.hote, port=a.port, log_level="warning",
                proxy_headers=False, **tls)


if __name__ == "__main__":
    main()
