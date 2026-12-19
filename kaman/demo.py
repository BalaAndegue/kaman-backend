"""Jeu de données fictif pour la démonstration."""
import base64
import json
import os
import random
import time
import uuid
from pathlib import Path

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


# Répartition choisie pour la démonstration (hypothèse, sans source statistique).
MOTIFS = {"Acte de naissance": 46, "Légalisation de signature": 30, "Acte de mariage": 13, "Acte de décès": 10}
FILIERES = {"Génie informatique": 34, "Réseaux et télécommunications": 20, "Génie civil": 22, "Gestion": 16, "Droit": 8}
NB_MAIRIE, NB_UNIVERSITE, NB_RARES = 400, 150, 3
JOUR = 86400


def personnes() -> list:
    """Personnes fictives, toujours les mêmes : noms et communes réels, associés au hasard.

    Les numéros commencent par 600 et les adresses finissent en example.org pour rester visiblement fictifs."""
    sources = json.loads((Path(__file__).parent / "jeu" / "sources.json").read_text(encoding="utf-8"))
    r, liste = random.Random(2026), []
    communes = sources["communes"]
    for i in range(NB_MAIRIE + NB_UNIVERSITE):
        nom = f"{r.choice(sources['prenoms'])} {' '.join(r.sample(sources['noms'], 2))}"
        service = "mairie" if i < NB_MAIRIE else "universite"
        if service == "mairie":
            contact = (f"{nom.split()[0]}.{nom.split()[1]}{i}@example.org".lower() if r.random() < .25
                       else "600 {:02d} {:02d} {:02d}".format(*(r.randrange(100) for _ in range(3))))
            motif = "Autre démarche" if i < NB_RARES else r.choices(list(MOTIFS), MOTIFS.values())[0]
            valeurs = {"nom": nom, "contact": contact, "motif": motif,
                       "commune": r.choices(list(communes), communes.values())[0]}
        else:
            valeurs = {"nom": nom, "numero_etudiant": f"ETU-26-{i:04d}",
                       "filiere": r.choices(list(FILIERES), FILIERES.values())[0]}
        liste.append({"identifiant": f"usager{i + 1:03d}", "service": service, "valeurs": valeurs})
    return liste


def _heure_ouvree(r, maintenant: int, jours_max: int) -> int:
    """Un jour de semaine passé, entre 8 h et 16 h."""
    while True:
        jour = time.localtime(maintenant - r.randrange(1, jours_max) * JOUR)
        if jour.tm_wday < 5:
            return int(time.mktime((*jour[:3], r.randrange(8, 16), r.randrange(60), r.randrange(60), 0, 0, -1)))


def garnir(app, maintenant: int, volume: bool = False):
    """Crée les comptes et un dossier ancien ; avec volume, une base de 551 dossiers et leur historique."""
    base, regles = app.state.base, app.state.regles
    with base.ouvrir() as c:
        if c.execute("SELECT 1 FROM coffre.comptes").fetchone():
            return
        empreinte = hacher(MOT_DE_PASSE)
        comptes, evenements = {}, []
        for identifiant, role, service, nom in COMPTES:
            i = c.execute("INSERT INTO coffre.comptes(identifiant, empreinte, role, service, nom) VALUES(?,?,?,?,?)",
                          (identifiant, empreinte, role, service, nom)).lastrowid
            comptes[identifiant] = {"id": i, "identifiant": identifiant, "role": role, "service": service, "nom": nom}

        def deposer(usager, service, cree, statut, agent, valeurs):
            regle = regles[service]
            dossier = {"id": str(uuid.uuid4()), "service": service,
                       "pseudonyme": base.cles.pseudonyme(service, usager["id"])}
            par_consentement = regle["base_juridique"]["type"] == "consentement"
            c.execute("INSERT INTO dossiers VALUES(?,?,?,?,?,?,?,?,?)",
                      (dossier["id"], service, dossier["pseudonyme"], statut, agent["id"], cree,
                       cree + regle["conservation_jours"] * JOUR, regle["version"], int(par_consentement)))
            for champ, texte in valeurs.items():
                v = chiffrer(base.cles.publique, dossier["id"], champ, texte)
                c.execute("INSERT INTO valeurs VALUES(?,?,?,?)", (dossier["id"], champ, v["iv"], v["chiffre"]))
                c.execute("INSERT INTO coffre.cles VALUES(?,?,?)", (dossier["id"], champ, v["cle"]))
            evenements.append((cree, usager, "collecte", Decision(True, "Collecte limitée aux champs prévus",
                                                                  tuple(sorted(regle["champs"]))), dossier, ""))
            if statut != regle["statuts"][0]:  # le dossier a été traité : l'agent l'a lu, puis a changé le statut
                lu = min(cree + 2 * 3600, maintenant - 60)
                f = regle["finalites"]["traiter_demande"]
                evenements.append((lu, agent, "lecture", Decision(True, "Agent affecté, finalité conforme",
                                                                  tuple(f["champs"])), dossier, "traiter_demande"))
                evenements.append((lu + 30, agent, "changement de statut", Decision(True, f"Statut : {statut}"), dossier, ""))

        deposer(comptes["joseph"], "mairie", maintenant - 120 * JOUR, "clôturé", comptes["paul"],
                {"nom": "Joseph Exemple", "contact": "600 00 00 00", "commune": "Yaoundé I", "motif": "Acte de mariage"})
        if volume:
            r = random.Random(2027)
            for n, p in enumerate(personnes()):
                i = c.execute("INSERT INTO coffre.comptes(identifiant, empreinte, role) VALUES(?,?,'usager')",
                              (p["identifiant"], empreinte)).lastrowid
                usager = {"id": i, "identifiant": p["identifiant"], "role": "usager", "service": None, "nom": None}
                cree = _heure_ouvree(r, maintenant, 95 if p["service"] == "mairie" else 80)
                age, statuts = (maintenant - cree) / JOUR, regles[p["service"]]["statuts"]
                statut = statuts[0] if age < 4 else statuts[1] if age < 20 or r.random() < .15 else r.choices(
                    statuts[1:], (1, 4) if p["service"] == "mairie" else (9, 1))[0]
                agent = comptes[("paul", "claire")[n % 2]] if p["service"] == "mairie" else comptes["daniel"]
                deposer(usager, p["service"], cree, statut, agent, p["valeurs"])
        evenements.sort(key=lambda e: e[0])
        for date, acteur, action, decision, dossier, finalite in evenements:
            base.journaliser(c, date, acteur, action, decision, dossier, finalite, regles[dossier["service"]]["version"])
