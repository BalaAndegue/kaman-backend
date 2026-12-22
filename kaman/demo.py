"""Jeu de données fictif pour la démonstration (insertions groupées : rapide même vers une base distante)."""
import base64
import json
import os
import random
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .coffre import GENESE, OAEP, b64, hacher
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
    ("ines", "ssi", None, "Inès (sécurité)"),
    ("lina", "usager", None, None),
    ("marc", "agent", "lycee", "Marc (agent)"),
    ("rose", "superviseur", "lycee", "Rose (superviseure)"),
    ("kaman", "admin", None, "Administration Kaman"),
]


def chiffrer(cle_coffre: str, dossier_id: str, champ: str, texte: str, publique=None) -> dict:
    """Même format que le chiffrement du navigateur, pour le jeu fictif et les tests."""
    cle, iv = AESGCM.generate_key(256), os.urandom(12)
    publique = publique or serialization.load_der_public_key(base64.b64decode(cle_coffre))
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


class Lot:
    """Lignes à insérer en une fois, et événements à sceller dans l'ordre chronologique."""

    def __init__(self):
        self.dossiers, self.valeurs, self.cles, self.evenements = [], [], [], []
        self.partages, self.exceptions, self.accords = [], [], []


def histoire_amina(lot, comptes, deposer, maintenant):
    """Le tableau de bord d'Amina a déjà une histoire : un contact justifié, une curiosité refusée, un partage,
    et une demande qui attend sa réponse."""
    amina, joseph, paul, claire, sophie, daniel = (comptes[n] for n in ("amina", "joseph", "paul", "claire", "sophie", "daniel"))
    cree = maintenant - 9 * JOUR
    d = deposer(amina, "mairie", cree, "confirmé", paul, {
        "nom": "Amina Exemple", "contact": "600 11 22 33", "commune": "Yaoundé III", "motif": "Acte de naissance"})
    contact, f = ("nom", "contact"), "contacter_usager"
    justification = "Créneau à déplacer, prévenir [PERSONNE_1]"
    lot.exceptions.append((d["id"], "mairie", paul["id"], f, justification, "acceptée", cree + 1 * JOUR,
                           cree + 1 * JOUR + 900, "superviseur", cree + 1 * JOUR + 600))
    lot.evenements += [
        (cree + 1 * JOUR, paul, "demande d'accès exceptionnel", Decision(True, "Demande transmise au superviseur", contact), d, f),
        (cree + 1 * JOUR + 600, sophie, "validation d'accès exceptionnel", Decision(
            True, f"Accès ouvert 5 min. Justification : {justification}", contact), d, f),
        (cree + 1 * JOUR + 700, paul, "lecture", Decision(True, "Accès exceptionnel validé par une autre personne", contact), d, f),
        (maintenant - 2 * JOUR, claire, "lecture", Decision(False, "Dossier non affecté à cet agent"), d, "traiter_demande"),
        (maintenant - JOUR, amina, "partage", Decision(True, "Partage ouvert pour 7 jour(s) à joseph : lecture", ("motif",)), d, "")]
    lot.partages.append((d["id"], amina["id"], joseph["id"], "motif", False, maintenant + 6 * JOUR))
    u = deposer(amina, "universite", maintenant - 30 * JOUR, "inscrit", daniel, {
        "nom": "Amina Exemple", "numero_etudiant": "ETU-26-9001", "filiere": "Génie informatique"})
    # Daniel attend l'accord d'Amina : c'est elle, et elle seule, qui ouvrira son nom.
    motif = "Vérifier l'identité avant l'édition de la carte d'étudiant"
    lot.exceptions.append((u["id"], "universite", daniel["id"], "verifier_identite", motif, "en attente",
                           maintenant - 3 * 3600, None, "usager", None))
    lot.evenements.append((maintenant - 3 * 3600, daniel, "demande d'accès exceptionnel",
                           Decision(True, "Demande transmise à la personne concernée", ("nom",)), u, "verifier_identite"))


def garnir(app, maintenant: int, volume: bool = False):
    """Crée les comptes et un dossier ancien ; avec volume, une base de 553 dossiers et leur historique."""
    base, regles = app.state.base, app.state.regles
    cles = base.cles
    publique = serialization.load_der_public_key(base64.b64decode(cles.publique))
    with base.ouvrir() as c:
        c.execute("SELECT pg_advisory_xact_lock(7004)")
        if c.execute("SELECT 1 FROM coffre.comptes LIMIT 1").fetchone():
            return
        empreinte, comptes, lot = hacher(MOT_DE_PASSE), {}, Lot()
        for identifiant, role, service, nom in COMPTES:
            i = c.execute("""INSERT INTO coffre.comptes(identifiant, empreinte, role, service, nom, cree_le)
                             VALUES(%s, %s, %s, %s, %s, %s) RETURNING id""",
                          (identifiant, empreinte, role, service, nom, maintenant - 200 * JOUR)).fetchone()["id"]
            comptes[identifiant] = {"id": i, "identifiant": identifiant, "role": role, "service": service, "nom": nom}

        def deposer(usager, service, cree, statut, agent, valeurs):
            regle = regles[service]
            dossier = {"id": str(uuid.uuid4()), "service": service,
                       "pseudonyme": cles.pseudonyme(service, usager["id"])}
            lot.dossiers.append((dossier["id"], service, dossier["pseudonyme"], statut, agent["id"], cree,
                                 cree + regle["conservation_jours"] * JOUR, regle["version"],
                                 regle["base_juridique"]["type"] == "consentement"))
            for champ, texte in valeurs.items():
                v = chiffrer(cles.publique, dossier["id"], champ, texte, publique)
                lot.valeurs.append((dossier["id"], champ, v["iv"], v["chiffre"]))
                lot.cles.append((dossier["id"], champ, v["cle"]))
            lot.evenements.append((cree, usager, "collecte", Decision(True, "Collecte limitée aux champs prévus",
                                                                      tuple(sorted(regle["champs"]))), dossier, ""))
            if statut != regle["statuts"][0]:  # le dossier a été traité : l'agent l'a lu, puis a changé le statut
                lu = min(cree + 2 * 3600, maintenant - 60)
                f = regle["finalites"]["traiter_demande"]
                lot.evenements.append((lu, agent, "lecture", Decision(True, "Agent affecté, finalité conforme",
                                                                      tuple(f["champs"])), dossier, "traiter_demande"))
                lot.evenements.append((lu + 30, agent, "changement de statut", Decision(True, f"Statut : {statut}"),
                                       dossier, ""))
            return dossier

        deposer(comptes["joseph"], "mairie", maintenant - 120 * JOUR, "clôturé", comptes["paul"],
                {"nom": "Joseph Exemple", "contact": "600 00 00 00", "commune": "Yaoundé I", "motif": "Acte de mariage"})
        if volume:
            liste = personnes()
            with c.cursor() as cur:
                cur.executemany("""INSERT INTO coffre.comptes(identifiant, empreinte, role, cree_le)
                                   VALUES(%s, %s, 'usager', %s)""",
                                [(p["identifiant"], empreinte, maintenant - 100 * JOUR) for p in liste])
            ids = {l["identifiant"]: l["id"] for l in c.execute(
                "SELECT id, identifiant FROM coffre.comptes WHERE identifiant LIKE 'usager%%'")}
            r = random.Random(2027)
            premier_claire = None
            for n, p in enumerate(liste):
                usager = {"id": ids[p["identifiant"]], "identifiant": p["identifiant"], "role": "usager",
                          "service": None, "nom": None}
                cree = _heure_ouvree(r, maintenant, 95 if p["service"] == "mairie" else 80)
                age, statuts = (maintenant - cree) / JOUR, regles[p["service"]]["statuts"]
                statut = statuts[0] if age < 4 else statuts[1] if age < 20 or r.random() < .15 else r.choices(
                    statuts[1:], (1, 4) if p["service"] == "mairie" else (9, 1))[0]
                agent = comptes[("paul", "claire")[n % 2]] if p["service"] == "mairie" else comptes["daniel"]
                d = deposer(usager, p["service"], cree, statut, agent, p["valeurs"])
                if agent["identifiant"] == "claire" and statut == statuts[0] and premier_claire is None:
                    premier_claire = d
            histoire_amina(lot, comptes, deposer, maintenant)
            # Lina, 15 ans, rattachée à Amina : son inscription au lycée attend l'accord d'un parent (art. 9 (3)).
            c.execute("UPDATE coffre.comptes SET mineur = TRUE, tuteur_id = %s, tutelle = 'acceptée' WHERE identifiant = 'lina'",
                      (comptes["amina"]["id"],))
            lina = deposer(comptes["lina"], "lycee", maintenant - 5 * 3600, "en attente", comptes["marc"], {
                "nom": "Lina Exemple", "date_naissance": "2011-03-14", "classe": "Seconde C", "contact_parent": "600 11 22 33"})
            lot.accords.append(lina["id"])
            if premier_claire:  # Sophie a une validation en attente dans sa boîte
                motif = "Pièce manquante : rappeler la personne avant son rendez-vous"
                lot.exceptions.append((premier_claire["id"], "mairie", comptes["claire"]["id"], "contacter_usager", motif,
                                       "en attente", maintenant - 2 * 3600, None, "superviseur", None))
                lot.evenements.append((maintenant - 2 * 3600, comptes["claire"], "demande d'accès exceptionnel",
                                       Decision(True, "Demande transmise au superviseur", ("nom", "contact")),
                                       premier_claire, "contacter_usager"))
            # Écran sécurité : un compte suspendu, un mot de passe temporaire en cours.
            c.execute("UPDATE coffre.comptes SET etat = 'suspendu' WHERE identifiant = 'usager007'")
            c.execute("UPDATE coffre.comptes SET temporaire_jusqu_au = %s WHERE identifiant = 'usager013'",
                      (maintenant + 18 * 3600,))
            ines = comptes["ines"]
            lot.evenements += [
                (maintenant - 5 * JOUR, ines, "suspension de compte",
                 Decision(True, "Compte usager007 : décision de l'administrateur sécurité"), None, ""),
                (maintenant - 6 * 3600, ines, "réinitialisation du mot de passe",
                 Decision(True, "Compte usager013 : mot de passe temporaire valable 24 h, sessions fermées"), None, "")]

        with c.cursor() as cur:
            cur.executemany("INSERT INTO donnees.dossiers VALUES(%s, %s, %s, %s, %s, %s, %s, %s, %s)", lot.dossiers)
            cur.executemany("INSERT INTO donnees.valeurs VALUES(%s, %s, %s, %s)", lot.valeurs)
            cur.executemany("INSERT INTO coffre.cles VALUES(%s, %s, %s)", lot.cles)
            cur.executemany("""INSERT INTO coffre.partages(dossier_id, proprietaire_id, beneficiaire_id, champs, modifier,
                               expire_le) VALUES(%s, %s, %s, %s, %s, %s)""", lot.partages)
            cur.executemany("""INSERT INTO coffre.exceptions(dossier_id, service, agent_id, finalite, justification, etat,
                               demande_le, expire_le, valideur, decide_le) VALUES(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                            lot.exceptions)
            for dossier_id in lot.accords:
                cur.execute("UPDATE donnees.dossiers SET accord_parental = 'en attente' WHERE id = %s", (dossier_id,))
            sceller(cur, cles, regles, sorted(lot.evenements, key=lambda e: e[0]))


def sceller(cur, cles, regles, evenements):
    """Chaîne les événements comme le ferait le journal en direct, puis les insère d'un coup."""
    dernier = cur.execute("SELECT id, sceau FROM coffre.journal ORDER BY id DESC LIMIT 1").fetchone()
    rang, precedent = (dernier["id"], dernier["sceau"]) if dernier else (0, GENESE)
    lignes = []
    for date, acteur, action, decision, dossier, finalite in evenements:
        rang += 1
        entree = {"id": rang, "date": int(date), "acteur": acteur["nom"] or acteur["identifiant"],
                  "role": acteur["role"], "action": action,
                  "dossier_id": dossier["id"] if dossier else None,
                  "service": dossier["service"] if dossier else acteur["service"],
                  "pseudonyme": dossier["pseudonyme"] if dossier else None,
                  "champs": ", ".join(decision.champs), "finalite": finalite,
                  "decision": "autorisé" if decision.autorise else "refusé", "motif": decision.motif,
                  "regle_version": regles[dossier["service"]]["version"] if dossier else ""}
        precedent = cles.sceau(precedent, entree)
        lignes.append((*entree.values(), precedent))
    if not lignes:
        return
    colonnes = ("id", "date", "acteur", "role", "action", "dossier_id", "service", "pseudonyme", "champs",
                "finalite", "decision", "motif", "regle_version", "sceau")
    cur.executemany(f"INSERT INTO coffre.journal({','.join(colonnes)}) VALUES({','.join(['%s'] * len(colonnes))})", lignes)
    cur.execute("INSERT INTO coffre.tete VALUES(1, %s) ON CONFLICT (id) DO UPDATE SET sceau = EXCLUDED.sceau",
                (cles.sceau_tete(rang, precedent),))
