"""Version 4 : consentement de la personne, sécurité des comptes, enveloppe entre serveurs, hébergement."""
import base64
import json
import time
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

import kaman.app as module
from conftest import COFFRE, URL, nouvelle_app
from kaman import enveloppe
from kaman.ca import Autorite, Identite
from kaman.canal import CanalRefuse, ClientServeur
from kaman.coffre import OAEP, b64
from kaman.demo import MOT_DE_PASSE, chiffrer, garnir
from kaman.soustraitant import NOM, NOM_SERVEUR, StockageFichier, creer_soustraitant_app

PRIVEE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIQUE = b64(PRIVEE.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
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
    def ouvrir(identifiant, mot_de_passe=MOT_DE_PASSE, attendu=200):
        c = TestClient(appli, base_url="https://localhost")
        r = c.post("/api/connexion", json={"identifiant": identifiant, "mot_de_passe": mot_de_passe})
        assert r.status_code == attendu, r.text
        return c
    return ouvrir


def deposer_univ(c, consentement=True):
    i, conf = str(uuid.uuid4()), c.get("/api/config").json()
    r = c.post("/api/dossiers", json={
        "id": i, "service": "universite", "regle_version": conf["regles"]["universite"]["version"],
        "consentement": consentement, "champs": {k: chiffrer(conf["cle_coffre"], i, k, v) for k, v in UNIV.items()}})
    assert r.status_code == 201, r.text
    return i


def lire(c, i, finalite=""):
    r = c.post(f"/api/dossiers/{i}/lecture", json={"finalite": finalite, "cle_publique": PUBLIQUE})
    if r.status_code != 200:
        return r
    return {k: AESGCM(PRIVEE.decrypt(base64.b64decode(v["cle"]), OAEP)).decrypt(
        base64.b64decode(v["iv"]), base64.b64decode(v["chiffre"]), f"{i}|{k}".encode()).decode()
        for k, v in r.json()["champs"].items()}


def demande_de(c, i):
    return next(e for e in c.get("/api/exceptions").json() if e["dossier_id"] == i)


# --- Consentement de la personne concernée ---

def test_la_personne_accorde_puis_referme_l_acces(client, horloge):
    amina, daniel = client("amina"), client("daniel")
    i = deposer_univ(amina)
    assert lire(daniel, i, "verifier_identite").status_code == 403
    r = daniel.post("/api/exceptions", json={"dossier_id": i, "finalite": "verifier_identite",
                                             "justification": "Carte d'étudiant à éditer"})
    assert r.status_code == 201 and r.json()["valideur"] == "usager"
    e = demande_de(amina, i)
    assert e["etat"] == "en attente" and e["champs"] == ["nom"] and e["agent"] == "Daniel (agent)"
    # Ni le superviseur, ni un autre usager ne répondent à la place de la personne.
    assert client("esther").post(f"/api/exceptions/{e['id']}/decision", json={"accepter": True}).status_code == 403
    assert client("joseph").post(f"/api/exceptions/{e['id']}/decision",
                                 json={"accepter": True, "minutes": 5}).status_code == 403
    assert amina.post(f"/api/exceptions/{e['id']}/decision", json={"accepter": True, "minutes": 7}).status_code == 422
    assert amina.post(f"/api/exceptions/{e['id']}/decision", json={"accepter": True, "minutes": 15}).status_code == 200
    assert lire(daniel, i, "verifier_identite") == {"nom": "Amina Test"}
    assert amina.post(f"/api/exceptions/{e['id']}/revocation").status_code == 200
    assert lire(daniel, i, "verifier_identite").status_code == 403
    actions = [l["action"] for l in amina.get("/api/journal").json()["entrees"]]
    assert actions[:4] == ["lecture", "révocation d'un accès", "lecture", "consentement à un accès"]


def test_l_acces_accorde_expire_seul(client, horloge):
    amina, daniel = client("amina"), client("daniel")
    i = deposer_univ(amina)
    daniel.post("/api/exceptions", json={"dossier_id": i, "finalite": "verifier_identite",
                                         "justification": "Carte d'étudiant à éditer"})
    e = demande_de(amina, i)
    amina.post(f"/api/exceptions/{e['id']}/decision", json={"accepter": True, "minutes": 5})
    horloge.t += 5 * 60
    assert lire(daniel, i, "verifier_identite").status_code == 403
    assert demande_de(amina, i)["etat"] == "expirée"


def test_refus_de_la_personne(client):
    amina, daniel = client("amina"), client("daniel")
    i = deposer_univ(amina)
    daniel.post("/api/exceptions", json={"dossier_id": i, "finalite": "verifier_identite",
                                         "justification": "Carte d'étudiant à éditer"})
    e = demande_de(amina, i)
    assert amina.post(f"/api/exceptions/{e['id']}/decision", json={"accepter": False}).status_code == 200
    assert demande_de(daniel, i)["etat"] == "rejetée"
    assert lire(daniel, i, "verifier_identite").status_code == 403


def test_le_superviseur_ne_valide_que_ses_demandes(client):
    amina, paul = client("amina"), client("paul")
    conf = amina.get("/api/config").json()
    i = str(uuid.uuid4())
    amina.post("/api/dossiers", json={"id": i, "service": "mairie", "regle_version": conf["regles"]["mairie"]["version"],
                                      "champs": {k: chiffrer(conf["cle_coffre"], i, k, v) for k, v in {
                                          "nom": "A", "contact": "600 00 00 01", "motif": "Acte de mariage",
                                          "commune": "Yaoundé I"}.items()}})
    paul.post("/api/exceptions", json={"dossier_id": i, "finalite": "contacter_usager",
                                       "justification": "Rendez-vous à déplacer"})
    e = demande_de(paul, i)
    assert e["valideur"] == "superviseur"
    assert amina.post(f"/api/exceptions/{e['id']}/decision", json={"accepter": True, "minutes": 5}).status_code == 403
    assert client("sophie").post(f"/api/exceptions/{e['id']}/decision", json={"accepter": True}).status_code == 200
    assert lire(paul, i, "contacter_usager")["contact"] == "600 00 00 01"


# --- Comptes : sécurité (SSI), mots de passe ---

def compte(ssi, identifiant):
    return next(c for c in ssi.get("/api/ssi/comptes").json() if c["identifiant"] == identifiant)


def test_ssi_gere_les_comptes_sans_voir_les_donnees(client, appli):
    TestClient(appli, base_url="https://localhost").post(
        "/api/inscription", json={"identifiant": "marcel", "mot_de_passe": "un-mot-de-passe-long"})
    marc = client("marcel", "un-mot-de-passe-long")
    i = deposer_univ(marc)
    ines = client("ines")
    assert lire(ines, i).status_code == 403
    assert ines.get("/api/dossiers").status_code == 403
    cible = compte(ines, "marcel")
    assert ines.post(f"/api/ssi/comptes/{cible['id']}/suspension", json={"suspendre": True}).status_code == 200
    assert marc.get("/api/moi").status_code == 401  # session fermée
    client("marcel", "un-mot-de-passe-long", attendu=403)
    r = ines.post(f"/api/ssi/comptes/{cible['id']}/reinitialisation").json()
    temporaire = r["mot_de_passe"]
    m = client("marcel", temporaire)
    assert m.get("/api/moi").json()["doit_changer"] is True
    assert m.post("/api/moi/mot-de-passe", json={"ancien": temporaire, "nouveau": "nouveau-secret-solide"}).status_code == 200
    assert m.get("/api/moi").json()["doit_changer"] is False
    client("marcel", "nouveau-secret-solide")
    # Les comptes partagés de la démonstration restent intacts.
    assert ines.post(f"/api/ssi/comptes/{compte(ines, 'amina')['id']}/suspension",
                     json={"suspendre": True}).status_code == 409
    apercu = ines.get("/api/ssi/apercu").json()
    assert apercu["integrite"]["integre"] and apercu["alertes"]


def test_mot_de_passe_temporaire_expire(client, appli, horloge):
    TestClient(appli, base_url="https://localhost").post(
        "/api/inscription", json={"identifiant": "lea", "mot_de_passe": "un-mot-de-passe-long"})
    ines = client("ines")
    temporaire = ines.post(f"/api/ssi/comptes/{compte(ines, 'lea')['id']}/reinitialisation").json()["mot_de_passe"]
    lea = client("lea", temporaire)
    horloge.t += 24 * 3600
    assert lea.get("/api/moi").status_code == 401
    ines = client("ines")  # sa propre session (1 h) a expiré aussi
    assert compte(ines, "lea")["etat"] == "suspendu"
    assert ines.post(f"/api/ssi/comptes/{compte(ines, 'lea')['id']}/suspension",
                     json={"suspendre": False}).status_code == 409  # il faut un nouveau temporaire


def test_tache_nocturne(horloge):
    app = nouvelle_app(demo=True, secret_taches="jeton-cron")
    garnir(app, horloge.t)
    c = TestClient(app, base_url="https://localhost")
    assert c.get("/api/taches/quotidiennes").status_code == 401
    assert c.get("/api/taches/quotidiennes", headers={"Authorization": "Bearer faux"}).status_code == 401
    horloge.t += 400 * 86400  # le dossier ancien de Joseph a dépassé sa durée de conservation
    r = c.get("/api/taches/quotidiennes", headers={"Authorization": "Bearer jeton-cron"})
    assert r.status_code == 200 and r.json()["purges"] == 1


def test_changement_de_mot_de_passe(client, appli):
    TestClient(appli, base_url="https://localhost").post(
        "/api/inscription", json={"identifiant": "nina", "mot_de_passe": "un-mot-de-passe-long"})
    nina, autre = client("nina", "un-mot-de-passe-long"), client("nina", "un-mot-de-passe-long")
    assert nina.post("/api/moi/mot-de-passe", json={"ancien": "faux-mot-de-passe", "nouveau": "x" * 12}).status_code == 403
    assert nina.post("/api/moi/mot-de-passe", json={"ancien": "un-mot-de-passe-long",
                                                    "nouveau": "encore-plus-long-1"}).status_code == 200
    assert nina.get("/api/moi").status_code == 200   # session renouvelée
    assert autre.get("/api/moi").status_code == 401  # les autres sessions sont fermées
    assert client("amina").post("/api/moi/mot-de-passe", json={
        "ancien": MOT_DE_PASSE, "nouveau": "pas-pour-la-demo"}).status_code == 409


def test_blocage_compte_en_base(appli):
    c = TestClient(appli, base_url="https://localhost")
    codes = [c.post("/api/connexion", json={"identifiant": "paul", "mot_de_passe": "faux"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    autre = TestClient(appli, base_url="https://localhost")  # un autre « serveur » voit le même compteur
    assert autre.post("/api/connexion", json={"identifiant": "paul", "mot_de_passe": MOT_DE_PASSE}).status_code == 429


def test_origines_admises(horloge):
    app = nouvelle_app(demo=True, origines=("https://kaman.example",))
    garnir(app, horloge.t)
    c = TestClient(app, base_url="https://api.example")
    corps = {"identifiant": "amina", "mot_de_passe": MOT_DE_PASSE}
    assert c.post("/api/connexion", json=corps, headers={"Origin": "https://pirate.example"}).status_code == 403
    assert c.post("/api/connexion", json=corps, headers={"Origin": "https://kaman.example"}).status_code == 200


# --- Enveloppe d'un serveur à l'autre ---

@pytest.fixture
def identites(tmp_path):
    ca = Autorite(tmp_path / "ca")
    return ca, ca.identite(tmp_path / "s", NOM_SERVEUR), ca.identite(tmp_path / "t", NOM)


def relier(app, base_url="https://soustraitant.example"):
    client = TestClient(app, base_url=base_url)

    def poster(chemin, corps):
        r = client.post(chemin, json=corps) if corps is not None else client.get(chemin)
        return r.status_code, r.json()
    return poster


def test_enveloppe_de_bout_en_bout(tmp_path, identites):
    _, serveur, st = identites
    stock = StockageFichier(tmp_path / "lots")
    poster = relier(creer_soustraitant_app(stock, st))
    vus = []

    def espion(chemin, corps):
        vus.append(json.dumps(corps))
        return poster(chemin, corps)
    lien = ClientServeur("https://soustraitant.example", serveur, NOM, poster=espion, mode="enveloppe")
    lot = {"service": "mairie", "finalite": "Statistiques", "seuil": 5, "arrondi": 5,
           "tableaux": {"Commune": {"effectifs": {"Yaoundé IV": 100}, "categories_retirees": False}}}
    assert lien.post("/lots", lot) == (200, {"recu": True, "principaux": {"Commune": "Yaoundé IV"}})
    assert stock.derniers()[0]["tableaux"]["Commune"]["effectifs"] == {"Yaoundé IV": 100}
    assert "Yaoundé" not in vus[-1] and "100" not in json.loads(vus[-1])["entete"].values()
    # Rejouer le même message : refusé.
    statut, r = poster("/enveloppe", lien.trames[0])
    assert statut == 400 and "rejoué" in r["erreur"]


def test_enveloppe_alteree_ou_d_un_intrus(tmp_path, identites):
    ca, serveur, st = identites
    poster = relier(creer_soustraitant_app(StockageFichier(tmp_path / "lots"), st))
    message, _ = enveloppe.sceller(serveur, st.cert, {"chemin": "/lots", "corps": {}})
    altere = {**message, "chiffre": base64.b64encode(b"x" * 40).decode()}
    assert poster("/enveloppe", altere)[0] == 400
    intrus = ca.identite(tmp_path / "i", "intrus")
    message, _ = enveloppe.sceller(intrus, st.cert, {"chemin": "/lots", "corps": {}})
    statut, r = poster("/enveloppe", message)
    assert statut == 400 and "certificat" in r["erreur"]
    ancien, _ = enveloppe.sceller(serveur, st.cert, {"chemin": "/lots", "corps": {}})
    ancien["entete"]["date"] -= 3600  # en-tête modifié : la signature ne correspond plus
    assert poster("/enveloppe", ancien)[0] == 400


def test_faux_destinataire_refuse(tmp_path, identites):
    ca, serveur, st = identites
    pirate = Autorite(tmp_path / "pirate").identite(tmp_path / "p", NOM)
    lien = ClientServeur("https://x.example", serveur, NOM,
                         poster=relier(creer_soustraitant_app(StockageFichier(tmp_path / "l"), pirate)), mode="enveloppe")
    with pytest.raises(Exception):
        lien.post("/lots", {})


# --- Jeu complet et hébergement ---

def test_jeu_complet_coherent(horloge):
    app = nouvelle_app(demo=True)
    debut = time.monotonic()
    garnir(app, horloge.t, volume=True)
    assert time.monotonic() - debut < 60
    c = TestClient(app, base_url="https://localhost")
    c.post("/api/connexion", json={"identifiant": "amina", "mot_de_passe": MOT_DE_PASSE})
    dossiers = c.get("/api/dossiers").json()
    assert len(dossiers) == 3 and any(d["tentatives"] for d in dossiers)
    assert [d["accord_parental"] for d in dossiers if d["titulaire"] == "lina"] == ["en attente"]
    assert any(e["etat"] == "en attente" and e["valideur"] == "usager" for e in c.get("/api/exceptions").json())
    j = c.get("/api/journal").json()
    assert j["integrite"]["integre"] and j["integrite"]["entrees"] > 1000


def test_point_d_entree_hebergement(tmp_path, monkeypatch, horloge):
    from cryptography.hazmat.primitives import serialization as s
    from kaman import hebergement
    ca = Autorite(tmp_path / "ca")
    serveur, st = ca.identite(tmp_path / "s", NOM_SERVEUR), ca.identite(tmp_path / "t", NOM)

    def pem(cle):
        return cle.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode()
    env = {"DATABASE_URL": URL, "KAMAN_SECRET": COFFRE._secret.hex(), "KAMAN_CLE_COFFRE": pem(COFFRE._cle),
           "KAMAN_ORIGINES": "https://kaman.example", "KAMAN_CA_RACINE": ca.chemin_racine.read_text(),
           "KAMAN_SERVEUR_CLE": pem(serveur.cle).replace("\n", "\\n"), "KAMAN_SERVEUR_CERT": serveur.chemin_cert.read_text(),
           "KAMAN_SOUSTRAITANT_CLE": pem(st.cle), "KAMAN_SOUSTRAITANT_CERT": st.chemin_cert.read_text(),
           "KAMAN_SOUSTRAITANT_URL": "https://kaman-api.example/soustraitant"}
    app = hebergement.creer_depuis_env(env)
    app.state.base.vider()
    try:
        c = TestClient(app, base_url="https://kaman-api.example")
        assert c.get("/api/sante").json()["ok"]
        conf = c.get("/api/config").json()
        assert conf["hebergement"] == "vercel" and "enveloppe" in conf["soustraitant"] and not conf["demo"]
        assert c.get("/soustraitant/identite").json()["nom"] == NOM
        assert Identite.depuis_textes(pem(serveur.cle).encode(), serveur.chemin_cert.read_bytes(),
                                      ca.chemin_racine.read_bytes()).nom == NOM_SERVEUR
    finally:
        app.state.base.fermer()


def test_le_personnel_ne_voit_pas_qui_est_derriere_un_pseudonyme(client):
    amina = client("amina")
    i = deposer_univ(amina)
    lire(amina, i)
    for qui in ("esther", "ines"):
        lignes = client(qui).get("/api/journal").json()["entrees"]
        assert lignes and all(l["acteur"] != "amina" for l in lignes)
        assert any(l["acteur"] == "Usager" and l["dossier_id"] == i for l in lignes)
    # Le superviseur ne voit pas les consultations de l'usager sur ses propres données.
    assert not any(l["action"] == "lecture" and l["role"] == "usager" for l in client("esther").get("/api/journal").json()["entrees"])
    # L'usager, lui, se reconnaît.
    assert any(l["vous"] for l in amina.get("/api/journal").json()["entrees"])


def test_attaques_simulees_reservees_aux_personnes_connectees(appli, client):
    anonyme = TestClient(appli, base_url="https://localhost")
    for chemin in ("/api/demo/vol-base", "/api/demo/falsifier-journal"):
        assert anonyme.post(chemin, json={}).status_code == 401
    assert anonyme.get("/api/demo/soustraitant").status_code == 401
    r = client("paul").post("/api/demo/falsifier-journal").json()
    assert r["original"]["acteur"] != "amina"
