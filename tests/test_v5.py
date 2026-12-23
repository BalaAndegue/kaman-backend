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
    # Elle ne voit au journal que ses propres actes, jamais ceux des usagers ou de la sécurité.
    lignes = client("kaman").get("/api/journal").json()["entrees"]
    assert lignes and all(l["role"] == "admin" for l in lignes)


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


def test_membrane_sensibilite_et_provenance(client, horloge):
    sophie = client("sophie")
    regle = sophie.get("/api/formulaire").json()["actuel"]
    assert regle["champs"]["nom"]["sensibilite"] == "elevee" and regle["champs"]["motif"]["sensibilite"] == "normale"
    regle["champs"]["motif"]["sensibilite"] = "secrete"
    assert sophie.post("/api/formulaire", json={"regle": regle}).status_code == 422
    regle["champs"]["motif"]["sensibilite"] = "elevee"  # le motif part chez le sous-traitant : refusé s'il devient sensible
    r = sophie.post("/api/formulaire", json={"regle": regle})
    assert r.status_code == 422 and "sous-traitant" in r.json()["erreur"]

    amina = client("amina")
    i, r = deposer(amina, "mairie", {"nom": "Amina Test", "contact": "600", "commune": "Yaoundé I", "motif": "Acte de mariage"})
    assert r.status_code == 201
    v = lire(amina, i).json()["champs"]
    assert v["contact"]["origine"] == "usager" and v["contact"]["modifie_le"] is None
    conf = amina.get("/api/config").json()
    nouvelle = chiffrer(conf["cle_coffre"], i, "contact", "677 00 00 00")
    assert amina.put(f"/api/dossiers/{i}/champs/contact", json={"valeur": nouvelle, "mot_de_passe": MOT_DE_PASSE}).status_code == 200
    v = lire(amina, i).json()["champs"]
    assert v["contact"]["origine"] == "usager" and v["contact"]["modifie_le"] == horloge.t
    # Correction par une personne de confiance : la provenance le dit, sans jamais nommer qui (le journal le sait).
    assert amina.post(f"/api/dossiers/{i}/partages", json={"identifiant": "joseph", "champs": ["contact"], "jours": 7,
                                                          "modifier": True}).status_code == 201
    assert client("joseph").put(f"/api/dossiers/{i}/champs/contact",
                                json={"valeur": nouvelle, "mot_de_passe": MOT_DE_PASSE}).status_code == 200
    assert lire(amina, i).json()["champs"]["contact"]["origine"] == "personne de confiance"


def test_administration_fiche_suspension_et_sante(client):
    admin, sophie, paul, amina = client("kaman"), client("sophie"), client("paul"), client("amina")
    # La fiche d'une structure : versions, équipe, compteurs ; aucun identifiant d'usager.
    fiche = admin.get("/api/admin/structures/mairie").json()
    assert fiche["versions"] and any(e["identifiant"] == "sophie" for e in fiche["equipe"])
    assert sum(s["n"] for s in fiche["statuts"]) > 0 and fiche["sensibles"] >= 1 and fiche["finalites"]
    texte = str(fiche)
    assert "amina" not in texte and "USG-" not in texte
    assert admin.get("/api/admin/structures/inconnue").status_code == 404
    assert amina.get("/api/admin/structures/mairie").status_code == 403
    assert sophie.get("/api/admin/sante").status_code == 403
    # L'usager dépose une demande de droit avant la suspension.
    q = amina.post("/api/requetes", json={"service": "mairie", "type": "acces", "precision": ""}).json()["id"]
    # Suspendre exige un motif ; le personnel perd aussitôt ses accès, l'usager ne peut plus déposer.
    assert admin.post("/api/admin/structures/mairie/suspension", json={"suspendre": True}).status_code == 422
    assert admin.post("/api/admin/structures/mairie/suspension", json={"suspendre": True, "motif": "Audit de conformité en cours"}).status_code == 200
    assert admin.post("/api/admin/structures/mairie/suspension", json={"suspendre": True, "motif": "encore une fois"}).status_code == 409
    assert paul.get("/api/dossiers").status_code == 401  # sessions fermées
    paul = client("paul")
    r = paul.get("/api/dossiers")
    assert r.status_code == 403 and "suspendue" in r.json()["erreur"]
    assert paul.get("/api/moi").json()["structure_suspendue"]["motif"] == "Audit de conformité en cours"
    assert client("rose").get("/api/dossiers").status_code == 200  # les autres structures continuent
    assert admin.get("/api/config").json()["suspendues"] == {"mairie": "Audit de conformité en cours"}
    i, r = deposer(amina, "mairie", {"nom": "Amina", "contact": "600", "commune": "Yaoundé I", "motif": "Acte de naissance"})
    assert r.status_code in (403, 422) and "suspendue" in r.json()["erreur"]
    # Les droits des usagers continuent : la superviseure répond encore.
    sophie = client("sophie")
    assert sophie.post(f"/api/requetes/{q}/reponse", json={"etat": "traitée", "reponse": "Copie envoyée."}).status_code == 200
    # Santé de la plateforme.
    s = admin.get("/api/admin/sante").json()
    assert s["integrite"]["integre"] is True
    assert s["suspendues"] == 1 and s["structures"] >= 3 and s["dossiers"] > 0 and s["journal"] > 0
    # Réactivation, et tout est au journal de l'administration.
    assert admin.post("/api/admin/structures/mairie/suspension", json={"suspendre": False}).status_code == 200
    assert client("paul").get("/api/dossiers").status_code == 200
    actions = [l["action"] for l in admin.get("/api/journal").json()["entrees"]]
    assert "suspension d'une structure" in actions and "réactivation d'une structure" in actions
