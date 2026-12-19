"""Jeu de données fictif pour la démonstration."""
import base64
import os
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .coffre import OAEP, b64, hacher
from .moteur import Decision

MOT_DE_PASSE = "demo-kaman-2026"
COMPTES = [
    ("amina", "usager", None, None),
    ("joseph", "usager", None, None),
    ("paul", "agent", "mairie", "Paul (agent)"),
    ("claire", "agent", "mairie", "Claire (agente)"),
    ("sophie", "superviseur", "mairie", "Sophie (superviseure)"),
    ("daniel", "agent", "universite", "Daniel (agent)"),
    ("esther", "superviseur", "universite", "Esther (superviseure)"),
]


def chiffrer(cle_coffre: str, dossier_id: str, champ: str, texte: str) -> dict:
    """Même format que crypto.js du frontend, pour le jeu fictif et les tests."""
    cle, iv = AESGCM.generate_key(256), os.urandom(12)
    publique = serialization.load_der_public_key(base64.b64decode(cle_coffre))
    return {"iv": b64(iv), "chiffre": b64(AESGCM(cle).encrypt(iv, texte.encode(), f"{dossier_id}|{champ}".encode())),
            "cle": b64(publique.encrypt(cle, OAEP))}


# 27 dossiers fictifs : assez pour des statistiques, avec une catégorie trop rare pour être transmise.
REPARTITION = {"Acte de naissance": 12, "Légalisation de signature": 7, "Mariage": 5, "Autre démarche": 3}


def garnir(app, maintenant: int, volume: bool = False):
    """Crée les comptes et un dossier ancien, dont la durée de conservation est dépassée."""
    base, regle = app.state.base, app.state.regles["mairie"]
    with base.ouvrir() as c:
        if c.execute("SELECT 1 FROM coffre.comptes").fetchone():
            return
        empreinte = hacher(MOT_DE_PASSE)
        ids = {}
        for identifiant, role, service, nom in COMPTES:
            ids[identifiant] = c.execute(
                "INSERT INTO coffre.comptes(identifiant, empreinte, role, service, nom) VALUES(?,?,?,?,?)",
                (identifiant, empreinte, role, service, nom)).lastrowid

        def deposer(identifiant, usager_id, cree, statut, valeurs):
            dossier = {"id": str(uuid.uuid4()), "service": "mairie",
                       "pseudonyme": base.cles.pseudonyme("mairie", usager_id)}
            c.execute("INSERT INTO dossiers VALUES(?,?,?,?,?,?,?,?,?)",
                      (dossier["id"], "mairie", dossier["pseudonyme"], statut, ids["paul"], cree,
                       cree + regle["conservation_jours"] * 86400, regle["version"], 0))
            for champ, texte in valeurs.items():
                v = chiffrer(base.cles.publique, dossier["id"], champ, texte)
                c.execute("INSERT INTO valeurs VALUES(?,?,?,?)", (dossier["id"], champ, v["iv"], v["chiffre"]))
                c.execute("INSERT INTO coffre.cles VALUES(?,?,?)", (dossier["id"], champ, v["cle"]))
            base.journaliser(c, cree, {"nom": None, "identifiant": identifiant, "role": "usager", "service": None},
                             "collecte", Decision(True, "Collecte limitée aux champs prévus", tuple(regle["champs"])),
                             dossier, version=regle["version"])

        deposer("joseph", ids["joseph"], maintenant - 120 * 86400, "clôturé",
                {"nom": "Joseph Exemple", "contact": "600 00 00 00", "motif": "Mariage"})
        if volume:
            motifs = [m for m, n in REPARTITION.items() for _ in range(n)]
            for i, motif in enumerate(motifs):
                nom = f"usager{i + 1:02d}"
                uid = c.execute("INSERT INTO coffre.comptes(identifiant, empreinte, role) VALUES(?,?,'usager')",
                                (nom, empreinte)).lastrowid
                deposer(nom, uid, maintenant - (80 - 3 * i) * 86400 if i < 26 else maintenant - 86400,
                        regle["statuts"][i % 3], {"nom": f"Personne Fictive {i + 1}", "contact": f"6000000{i:02d}", "motif": motif})
