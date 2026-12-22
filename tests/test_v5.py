"""Formulaires publiés par les structures, administration Kaman, autorité parentale, exercice des droits."""
import base64
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import kaman.app as module
from conftest import nouvelle_app
from kaman.coffre import b64
from kaman.demo import MOT_DE_PASSE, chiffrer, garnir

PRIVEE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIQUE = b64(PRIVEE.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


class Horloge:
    t = 1_800_000_000


@pytest.fixture
def horloge(monkeypatch):
    h = Horloge()
    monkeypatch.setattr(module, "maintenant", lambda: h.t)
    return h


@pytest.fixture
def appli(horloge):
    a = nouvelle_app(demo=True)
    garnir(a, horloge.t, volume=True)
    return a


@pytest.fixture
def client(appli):
    def ouvrir(identifiant, mot_de_passe=MOT_DE_PASSE):
        c = TestClient(appli, base_url="https://localhost")
        r = c.post("/api/connexion", json={"identifiant": identifiant, "mot_de_passe": mot_de_passe})
        assert r.status_code == 200, r.text
        return c
    return ouvrir


def deposer(c, service, valeurs):
    conf, i = c.get("/api/config").json(), str(uuid.uuid4())
    return i, c.post("/api/dossiers", json={"id": i, "service": service, "regle_version": conf["regles"][service]["version"],
                                            "consentement": True,
                                            "champs": {k: chiffrer(conf["cle_coffre"], i, k, v) for k, v in valeurs.items()}})


def lire(c, i, finalite=""):
    return c.post(f"/api/dossiers/{i}/lecture", json={"finalite": finalite, "cle_publique": PUBLIQUE})


def test_la_structure_publie_une_nouvelle_version(client):
    sophie = client("sophie")
    f = sophie.get("/api/formulaire").json()
    regle = f["actuel"]
    regle["champs"]["piece"] = {"libelle": "Pièce d'identité fournie", "type": "oui_non", "section": "Votre demande"}
    sans_finalite = sophie.post("/api/formulaire", json={"regle": regle})
    assert sans_finalite.status_code == 422 and "minimisation" in sans_finalite.json()["erreur"]
    regle["finalites"]["traiter_demande"]["champs"].append("piece")
    r = sophie.post("/api/formulaire", json={"regle": regle})
    assert r.status_code == 200 and r.json()["version"] == "1.4"
    conf = client("amina").get("/api/config").json()
    assert conf["regles"]["mairie"]["version"] == "1.4" and conf["regles"]["mairie"]["champs"]["piece"]["choix"] == ["Oui", "Non"]
    # Un ancien formulaire est refusé : la notice a changé.
    amina = client("amina")
    i, r = deposer(amina, "mairie", {"nom": "A", "contact": "600", "commune": "Yaoundé I", "motif": "Acte de mariage", "piece": "Oui"})
    assert r.status_code == 201
    assert any(l["action"] == "publication du formulaire" for l in sophie.get("/api/journal").json()["entrees"])
    assert client("paul").post("/api/formulaire", json={"regle": regle}).status_code == 403


def test_champ_facultatif_et_types(client):
    amina = client("amina")
    i, r = deposer(amina, "mairie", {"nom": "A", "contact": "600", "commune": "Yaoundé I", "motif": "Acte de mariage"})
    assert r.status_code == 201  # la date souhaitée est facultative
    i, r = deposer(amina, "mairie", {"nom": "A", "contact": "600", "commune": "Yaoundé I"})
    assert r.status_code == 422 and "motif" in r.json()["erreur"]


def test_administration_affilie_une_structure(client):
    admin = client("kaman")
    r = admin.post("/api/admin/structures", json={"service": "clinique", "libelle": "Clinique (fictive) : consultation",
                                                  "responsable": "Clinique de démonstration", "superviseur": "dr.ngo",
                                                  "nom_superviseur": "Dr Ngo (superviseur)"})
    assert r.status_code == 201
    temporaire = r.json()["superviseur"]["mot_de_passe"]
    assert any(s["service"] == "clinique" for s in admin.get("/api/admin/structures").json())
    chef = client("dr.ngo", temporaire)
    agent = chef.post("/api/equipe", json={"identifiant": "awa", "nom": "Awa (agente)"}).json()
    assert agent["mot_de_passe"] and any(e["identifiant"] == "awa" for e in chef.get("/api/equipe").json())
    i, r = deposer(client("amina"), "clinique", {"nom": "Amina", "contact": "600", "objet": "Rendez-vous"})
    assert r.status_code == 201
    assert client("awa", agent["mot_de_passe"]).get("/api/dossiers").json()[0]["id"] == i
    assert client("amina").post("/api/admin/structures", json={}).status_code in (403, 422)


def test_mineur_et_accord_parental(client, appli):
    amina, marc = client("amina"), client("marc")
    lina = next(d for d in amina.get("/api/dossiers").json() if d["titulaire"] == "lina")
    assert lina["accord_parental"] == "en attente"
    assert lire(marc, lina["id"], "traiter_demande").status_code == 403
    assert client("lina").post(f"/api/dossiers/{lina['id']}/accord-parental", json={"accepter": True}).status_code == 403
    assert amina.post(f"/api/dossiers/{lina['id']}/accord-parental", json={"accepter": True}).status_code == 200
    assert lire(marc, lina["id"], "traiter_demande").status_code == 200
    # Un mineur sans parent rattaché ne peut rien déposer.
    anonyme = TestClient(appli, base_url="https://localhost")
    assert anonyme.post("/api/inscription", json={"identifiant": "tom", "mot_de_passe": "un-mot-de-passe-long",
                                                  "mineur": True, "tuteur": "personne"}).status_code == 422
    assert anonyme.post("/api/inscription", json={"identifiant": "tom", "mot_de_passe": "un-mot-de-passe-long",
                                                  "mineur": True, "tuteur": "joseph"}).status_code == 201
    tom = client("tom", "un-mot-de-passe-long")
    i, r = deposer(tom, "lycee", {"nom": "Tom", "date_naissance": "2012-01-01", "classe": "Seconde A", "contact_parent": "600"})
    assert r.status_code == 422 and "rattachement" in r.json()["erreur"]
    joseph = client("joseph")
    enfant = joseph.get("/api/tutelle").json()["enfants"][0]
    assert joseph.post(f"/api/tutelle/{enfant['id']}/decision", json={"accepter": True}).status_code == 200
    i, r = deposer(tom, "lycee", {"nom": "Tom", "date_naissance": "2012-01-01", "classe": "Seconde A", "contact_parent": "600"})
    assert r.status_code == 201
    assert any(d["id"] == i and d["accord_parental"] == "en attente" for d in joseph.get("/api/dossiers").json())


def test_demande_d_exercice_d_un_droit(client):
    amina, sophie = client("amina"), client("sophie")
    assert amina.post("/api/requetes", json={"service": "mairie", "type": "inconnu"}).status_code == 422
    r = amina.post("/api/requetes", json={"service": "mairie", "type": "acces", "precision": "Tout ce que vous avez"})
    assert r.status_code == 201
    q = sophie.get("/api/requetes").json()[0]
    assert "compte_id" not in q and q["pseudonyme"].startswith("USG-")
    assert sophie.post(f"/api/requetes/{q['id']}/reponse", json={"etat": "traitée", "reponse": "Copie disponible dans votre espace."}).status_code == 200
    assert amina.get("/api/requetes").json()[0]["etat"] == "traitée"
    assert any(l["action"] == "réponse à une demande de droit" for l in amina.get("/api/journal").json()["entrees"])
