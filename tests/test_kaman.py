"""Scénarios T01 à T07 de la conception, plus les attaques simulées."""
import base64
import json
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

import kaman.app as module
from kaman import moteur
from conftest import nouvelle_app
from kaman.coffre import OAEP, b64
from kaman.demo import MOT_DE_PASSE, chiffrer, garnir

PRIVEE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIQUE = b64(PRIVEE.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
MAIRIE = {"nom": "Amina Test", "contact": "699 11 22 33", "motif": "Acte de mariage", "commune": "Yaoundé III"}
LU = {"motif": "Acte de mariage", "commune": "Yaoundé III"}
UNIV = {"nom": "Amina Test", "numero_etudiant": "SJ-001", "filiere": "Droit"}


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
    garnir(a, horloge.t)
    return a


@pytest.fixture
def client(appli):
    def ouvrir(identifiant):
        c = TestClient(appli, base_url="https://localhost")
        assert c.post("/api/connexion", json={"identifiant": identifiant, "mot_de_passe": MOT_DE_PASSE}).status_code == 200
        return c
    return ouvrir


def deposer(c, service="mairie", champs=None, consentement=False):
    champs, i = champs or (MAIRIE if service == "mairie" else UNIV), str(uuid.uuid4())
    cle = c.get("/api/config").json()["cle_coffre"]
    version = c.get("/api/config").json()["regles"][service]["version"]
    return i, c.post("/api/dossiers", json={
        "id": i, "service": service, "regle_version": version, "consentement": consentement,
        "champs": {k: chiffrer(cle, i, k, v) for k, v in champs.items()}})


def lire(c, i, finalite=""):
    r = c.post(f"/api/dossiers/{i}/lecture", json={"finalite": finalite, "cle_publique": PUBLIQUE})
    if r.status_code != 200:
        return r
    return {k: AESGCM(PRIVEE.decrypt(base64.b64decode(v["cle"]), OAEP)).decrypt(
        base64.b64decode(v["iv"]), base64.b64decode(v["chiffre"]), f"{i}|{k}".encode()).decode()
        for k, v in r.json()["champs"].items()}


def test_t01_champ_inutile_rejete(client):
    _, r = deposer(client("amina"), champs={**MAIRIE, "religion": "x"})
    assert r.status_code == 422 and "religion" in r.json()["erreur"]


def test_t02_agent_affecte_voit_le_minimum(client):
    i, r = deposer(client("amina"))
    assert r.status_code == 201
    paul = client("paul")
    assert lire(paul, i, "traiter_demande") == LU
    ligne = next(l for l in paul.get("/api/dossiers").json() if l["id"] == i)
    assert all(l["id"] != i for l in client("claire").get("/api/dossiers").json())  # moindre privilège
    assert ligne["pseudonyme"].startswith("USG-") and "agent_id" not in ligne


def test_t03_agent_non_affecte_refuse_et_trace(client):
    amina = client("amina")
    i, _ = deposer(amina)
    assert lire(client("claire"), i, "traiter_demande").status_code == 403
    derniere = amina.get("/api/journal").json()["entrees"][0]
    assert (derniere["acteur"], derniere["decision"]) == ("Claire (agente)", "refusé")


def test_t04_acces_exceptionnel(client, horloge):
    i, _ = deposer(client("amina"))
    paul, sophie = client("paul"), client("sophie")
    assert lire(paul, i, "contacter_usager").status_code == 403
    demande = {"dossier_id": i, "finalite": "contacter_usager", "justification": "Créneau à déplacer"}
    assert paul.post("/api/exceptions", json=demande).status_code == 201
    n = sophie.get("/api/exceptions").json()[0]["id"]
    for autre in ("paul", "claire", "esther", "amina"):
        assert client(autre).post(f"/api/exceptions/{n}/decision", json={"accepter": True}).status_code == 403
    assert lire(paul, i, "contacter_usager").status_code == 403
    assert sophie.post(f"/api/exceptions/{n}/decision", json={"accepter": True}).status_code == 200
    assert lire(paul, i, "contacter_usager") == {"nom": "Amina Test", "contact": "699 11 22 33"}
    assert lire(client("claire"), i, "contacter_usager").status_code == 403
    horloge.t += 300
    assert lire(paul, i, "contacter_usager").status_code == 403


def test_exception_rejetee(client):
    i, _ = deposer(client("amina"))
    paul, sophie = client("paul"), client("sophie")
    paul.post("/api/exceptions", json={"dossier_id": i, "finalite": "contacter_usager", "justification": "Par curiosité"})
    n = sophie.get("/api/exceptions").json()[0]["id"]
    assert sophie.post(f"/api/exceptions/{n}/decision", json={"accepter": False}).status_code == 200
    assert lire(paul, i, "contacter_usager").status_code == 403


def test_t05_correction_avec_identite(client):
    amina = client("amina")
    i, _ = deposer(amina)
    v = chiffrer(amina.get("/api/config").json()["cle_coffre"], i, "contact", "677 00 00 00")
    url = f"/api/dossiers/{i}/champs/contact"
    assert amina.put(url, json={"valeur": v, "mot_de_passe": "faux"}).status_code == 403
    assert client("joseph").put(url, json={"valeur": v, "mot_de_passe": MOT_DE_PASSE}).status_code == 403
    assert amina.put(url, json={"valeur": v, "mot_de_passe": MOT_DE_PASSE}).status_code == 200
    assert lire(amina, i)["contact"] == "677 00 00 00"


def test_t06_base_volee_illisible(client, appli):
    i, _ = deposer(client("amina"))
    with appli.state.base.ouvrir() as c:
        def copier(tables):
            return json.dumps([c.execute(f"SELECT * FROM {t}").fetchall() for t in tables], default=str, ensure_ascii=False)
        metier, tout = copier(("donnees.dossiers", "donnees.valeurs")), copier(module.TABLES_VOLEES)
    for texte in (*MAIRIE.values(), "amina"):  # le schéma métier ne contient même pas l'identifiant de connexion
        assert texte not in metier
    for texte in MAIRIE.values():  # la base entière ne contient aucune valeur personnelle
        assert texte not in tout
    r = client("amina").post("/api/demo/vol-base", json={"recherche": "Amina Test"}).json()
    assert r["occurrences"] == 0 and r["lignes"]


def test_t07_conservation_et_purge(client, horloge):
    i, _ = deposer(client("amina"))
    horloge.t += 90 * 86400
    r = lire(client("paul"), i, "traiter_demande")
    assert r.status_code == 403 and "conservation" in r.json()["erreur"]
    assert client("sophie").post("/api/purge").json()["supprimes"] == 2  # + le dossier ancien de Joseph
    assert client("amina").get("/api/dossiers").json() == []


def test_universite_meme_moteur_et_retrait(client):
    amina, daniel = client("amina"), client("daniel")
    assert deposer(amina, "universite")[1].status_code == 422  # sans consentement
    i, r = deposer(amina, "universite", consentement=True)
    assert r.status_code == 201
    assert lire(daniel, i, "traiter_demande") == {"numero_etudiant": "SJ-001", "filiere": "Droit"}
    assert amina.post(f"/api/dossiers/{i}/retrait-consentement").status_code == 200
    assert lire(daniel, i, "traiter_demande").status_code == 403


def test_pas_de_rapprochement_entre_services(client):
    amina = client("amina")
    i, _ = deposer(amina)
    deposer(amina, "universite", consentement=True)
    assert len({l["pseudonyme"] for l in amina.get("/api/dossiers").json()}) == 2
    assert lire(client("daniel"), i, "traiter_demande").status_code == 403
    assert all(l["service"] == "universite" for l in client("daniel").get("/api/dossiers").json())


def test_finalite_inconnue_et_autre_usager(client):
    i, _ = deposer(client("amina"))
    assert lire(client("paul"), i, "prospection").status_code == 403
    assert lire(client("joseph"), i).status_code == 403
    assert lire(client("sophie"), i, "traiter_demande").status_code == 403  # valider n'est pas lire


def test_effacement_detruit_les_cles(client, appli):
    amina = client("amina")
    i, _ = deposer(amina)
    with appli.state.base.ouvrir() as c:
        assert c.execute("SELECT count(*) AS n FROM coffre.cles WHERE dossier_id=%s", (i,)).fetchone()["n"] == 4
    assert amina.delete(f"/api/dossiers/{i}").status_code == 200
    with appli.state.base.ouvrir() as c:
        for table in ("coffre.cles", "donnees.valeurs", "donnees.dossiers"):
            colonne = "id" if table == "donnees.dossiers" else "dossier_id"
            assert c.execute(f"SELECT count(*) AS n FROM {table} WHERE {colonne}=%s", (i,)).fetchone()["n"] == 0
    assert amina.get("/api/journal").json()["entrees"][0]["action"] == "effacement"


@pytest.mark.parametrize("sql", [
    "UPDATE coffre.journal SET acteur='Personne' WHERE id=2",
    "DELETE FROM coffre.journal WHERE id=2",
    "DELETE FROM coffre.journal WHERE id=(SELECT MAX(id) FROM coffre.journal)",
])
def test_journal_falsifie_detecte(client, appli, sql):
    amina = client("amina")
    i, _ = deposer(amina)
    lire(client("claire"), i, "traiter_demande")
    assert amina.get("/api/journal").json()["integrite"]["integre"]
    with appli.state.base.ouvrir() as c:
        c.execute(sql)
    assert not amina.get("/api/journal").json()["integrite"]["integre"]


def test_simulation_falsification_sans_effet_reel(client):
    amina = client("amina")
    deposer(amina)
    r = amina.post("/api/demo/falsifier-journal").json()
    assert r["avant"]["integre"] and not r["apres"]["integre"]
    assert amina.get("/api/journal").json()["integrite"]["integre"]


def test_session_origine_et_essais(client, appli):
    nu = TestClient(appli, base_url="https://localhost")
    assert nu.get("/api/dossiers").status_code == 401
    assert client("amina").post("/api/deconnexion", headers={"Origin": "https://pirate.example"}).status_code == 403
    faux = {"identifiant": "paul", "mot_de_passe": "faux"}
    assert [nu.post("/api/connexion", json=faux).status_code for _ in range(6)] == [401] * 5 + [429]


def test_chiffrement_invalide_refuse(client):
    amina = client("amina")
    i = str(uuid.uuid4())
    v = {"iv": "A" * 16, "chiffre": "A" * 24, "cle": "A" * 512}
    r = amina.post("/api/dossiers", json={"id": i, "service": "mairie", "regle_version": "1.2",
                                          "champs": {k: v for k in MAIRIE}})
    assert r.status_code == 422


def test_attaques_absentes_hors_demo(tmp_path):
    c = TestClient(nouvelle_app(), base_url="https://localhost")
    assert c.post("/api/demo/vol-base", json={}).status_code in (404, 405)


def test_regle_incoherente_refusee(tmp_path):
    (tmp_path / "x.json").write_text("{}")
    with pytest.raises(ValueError):
        moteur.charger_regles(tmp_path)


def test_interface_servie_sans_le_reste(tmp_path):
    public = tmp_path / "frontend" / "public"
    public.mkdir(parents=True)
    (public / "index.html").write_text("accueil")
    (tmp_path / "frontend" / "secret.txt").write_text("non")
    c = TestClient(nouvelle_app(interface=public), base_url="https://localhost")
    assert c.get("/").text == "accueil"
    assert c.get("/%2e%2e/secret.txt").status_code == 404
    assert c.get("/api/config").status_code == 200


def test_signalement_et_reponse(client):
    amina = client("amina")
    i, _ = deposer(amina)
    lire(client("claire"), i, "traiter_demande")
    ligne = amina.get("/api/journal").json()["entrees"][0]
    motif = amina.get("/api/config").json()["motifs_signalement"][0]
    corps = {"journal_id": ligne["id"], "motif": motif}
    assert client("joseph").post("/api/signalements", json=corps).status_code == 404
    assert amina.post("/api/signalements", json={**corps, "motif": "texte libre"}).status_code == 422
    assert amina.post("/api/signalements", json=corps).status_code == 201
    assert amina.post("/api/signalements", json=corps).status_code == 409
    assert client("esther").get("/api/signalements").json() == []
    sophie = client("sophie")
    s = sophie.get("/api/signalements").json()[0]
    assert s["acteur"] == "Claire (agente)"
    reponse = {"reponse": sophie.get("/api/config").json()["reponses_signalement"][1]}
    for autre in ("esther", "claire", "amina"):
        assert client(autre).post(f"/api/signalements/{s['id']}/reponse", json=reponse).status_code in (403, 404)
    assert sophie.post(f"/api/signalements/{s['id']}/reponse", json=reponse).status_code == 200
    assert amina.get("/api/signalements").json()[0]["reponse"] == reponse["reponse"]
    assert amina.get("/api/journal").json()["integrite"]["integre"]
