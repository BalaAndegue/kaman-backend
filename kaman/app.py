"""API du prototype Kaman. Sert aussi l'interface (dépôt kaman-frontend), sur la même origine."""
import base64
import hashlib
import secrets
import shutil
import sqlite3
import tempfile
import time
import uuid
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import moteur
from .base import Base, Refus
from .coffre import Coffre, hacher, verifier

ICI = Path(__file__).parent
DUREE_SESSION = 3600
ESSAIS_MAX, BLOCAGE = 5, 60
EMPREINTE_FACTICE = hacher("compte inexistant")


def maintenant() -> int:
    return int(time.time())


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Valeur(Strict):
    iv: str = Field(min_length=16, max_length=16)
    chiffre: str = Field(min_length=24, max_length=4000)
    cle: str = Field(min_length=100, max_length=1000)


class Connexion(Strict):
    identifiant: str = Field(max_length=64)
    mot_de_passe: str = Field(max_length=200)


class Inscription(Strict):
    identifiant: str = Field(pattern=r"^[a-z0-9._-]{3,32}$")
    mot_de_passe: str = Field(min_length=12, max_length=200)


class Depot(Strict):
    id: uuid.UUID
    service: str = Field(max_length=40)
    regle_version: str = Field(max_length=20)
    consentement: bool = False
    champs: dict[str, Valeur] = Field(max_length=20)


class Lecture(Strict):
    finalite: str = Field(default="", max_length=60)
    cle_publique: str = Field(min_length=300, max_length=1200)


class Correction(Strict):
    valeur: Valeur
    mot_de_passe: str = Field(max_length=200)


class Statut(Strict):
    statut: str = Field(max_length=40)


class DemandeException(Strict):
    dossier_id: str = Field(max_length=40)
    finalite: str = Field(max_length=60)
    justification: str = Field(min_length=10, max_length=300)


class DecisionException(Strict):
    accepter: bool


class Recherche(Strict):
    recherche: str = Field(default="", max_length=100)


def creer_app(donnees: Path, coffre: Path, demo: bool = False, duree_exception: int = 300,
              interface: Path | None = None) -> FastAPI:
    regles = moteur.charger_regles(ICI / "regles")
    cles = Coffre(coffre)
    base = Base(donnees, coffre, cles)
    essais: dict[str, list] = {}

    app = FastAPI(title="Kaman", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.base, app.state.regles = base, regles

    @app.middleware("http")
    async def entetes(request: Request, suite):
        origine = request.headers.get("origin")
        if request.method not in ("GET", "HEAD") and origine and urlsplit(origine).netloc != request.headers.get("host"):
            return JSONResponse({"erreur": "Origine refusée"}, 403)
        reponse = await suite(request)
        reponse.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["Referrer-Policy"] = "no-referrer"
        reponse.headers["Cache-Control"] = "no-store"
        return reponse

    @app.exception_handler(Refus)
    async def sur_refus(_, e: Refus):
        return JSONResponse({"erreur": e.message}, e.code)

    @app.exception_handler(RequestValidationError)
    async def sur_invalide(_, e):
        # On ne renvoie pas le contenu reçu : il pourrait contenir des données personnelles.
        ou = ", ".join(sorted({".".join(str(x) for x in err["loc"][1:]) for err in e.errors()}))
        return JSONResponse({"erreur": f"Requête invalide ({ou})"}, 422)

    # --- Outils communs ---

    def acteur(c, request: Request, *roles):
        jeton = hashlib.sha256(request.cookies.get("session", "").encode()).hexdigest()
        l = c.execute("""SELECT p.* FROM coffre.sessions s JOIN coffre.comptes p ON p.id = s.compte_id
                         WHERE s.jeton = ? AND s.expire_le > ?""", (jeton, maintenant())).fetchone()
        if l is None:
            raise Refus(401, "Connexion requise")
        if roles and l["role"] not in roles:
            raise Refus(403, "Action non prévue pour votre rôle")
        return dict(l)

    def trouver(c, dossier_id):
        l = c.execute("SELECT * FROM dossiers WHERE id = ?", (dossier_id,)).fetchone()
        if l is None:
            raise Refus(404, "Dossier introuvable")
        return dict(l)

    def proprietaire(a, dossier) -> bool:
        return a["role"] == "usager" and cles.pseudonyme(dossier["service"], a["id"]) == dossier["pseudonyme"]

    def pseudonymes(a) -> list:
        return [cles.pseudonyme(s, a["id"]) for s in regles]

    def trancher(c, a, action, d, dossier=None, finalite="", version="", code=403):
        """Journalise la décision, puis arrête l'opération si elle est refusée."""
        base.journaliser(c, maintenant(), a, action, d, dossier, finalite, version)
        if not d.autorise:
            raise Refus(code, d.motif)

    def exiger_proprietaire(c, a, dossier, action):
        if not proprietaire(a, dossier):
            trancher(c, a, action, moteur.refus("Ce dossier ne vous appartient pas"), dossier)

    def verifier_mot_de_passe(identifiant, mot_de_passe, empreinte):
        """Renvoie vrai si le mot de passe est bon ; bloque une minute après cinq échecs."""
        echecs = [t for t in essais.get(identifiant, []) if t > maintenant() - BLOCAGE]
        if len(echecs) >= ESSAIS_MAX:
            raise Refus(429, "Trop d'essais : patientez une minute")
        if verifier(mot_de_passe, empreinte):
            essais.pop(identifiant, None)
            return True
        if len(essais) > 10_000:
            essais.clear()
        essais[identifiant] = echecs + [maintenant()]
        return False

    def controler_valeur(v: Valeur):
        try:
            iv = base64.b64decode(v.iv, validate=True)
            base64.b64decode(v.chiffre, validate=True)
            cles.verifier_enveloppe(v.cle)
        except ValueError:
            raise Refus(422, "Chiffrement invalide") from None
        if len(iv) != 12:
            raise Refus(422, "Chiffrement invalide")

    def ranger(c, dossier_id, champ, v: Valeur):
        c.execute("INSERT OR REPLACE INTO valeurs VALUES(?,?,?,?)", (dossier_id, champ, v.iv, v.chiffre))
        c.execute("INSERT OR REPLACE INTO coffre.cles VALUES(?,?,?)", (dossier_id, champ, v.cle))

    def detruire(c, dossier_id):
        for table in ("valeurs", "coffre.cles", "coffre.exceptions"):
            c.execute(f"DELETE FROM {table} WHERE dossier_id = ?", (dossier_id,))
        c.execute("DELETE FROM dossiers WHERE id = ?", (dossier_id,))

    # --- Comptes ---

    @app.post("/api/inscription", status_code=201)
    def inscription(corps: Inscription):
        with base.ouvrir() as c:
            try:
                c.execute("INSERT INTO coffre.comptes(identifiant, empreinte, role) VALUES(?,?,'usager')",
                          (corps.identifiant, hacher(corps.mot_de_passe)))
            except sqlite3.IntegrityError:
                raise Refus(409, "Identifiant déjà pris") from None
        return {"ok": True}

    @app.post("/api/connexion")
    def connexion(corps: Connexion, reponse: Response):
        with base.ouvrir() as c:
            l = c.execute("SELECT * FROM coffre.comptes WHERE identifiant = ?", (corps.identifiant,)).fetchone()
            bon = verifier_mot_de_passe(corps.identifiant, corps.mot_de_passe,
                                        l["empreinte"] if l else EMPREINTE_FACTICE)
            if not (l and bon):
                raise Refus(401, "Identifiant ou mot de passe incorrect")
            jeton = secrets.token_urlsafe(32)
            c.execute("DELETE FROM coffre.sessions WHERE expire_le <= ?", (maintenant(),))
            c.execute("INSERT INTO coffre.sessions VALUES(?,?,?)",
                      (hashlib.sha256(jeton.encode()).hexdigest(), l["id"], maintenant() + DUREE_SESSION))
        reponse.set_cookie("session", jeton, max_age=DUREE_SESSION, httponly=True, secure=True, samesite="strict")
        return {"ok": True}

    @app.post("/api/deconnexion")
    def deconnexion(request: Request, reponse: Response):
        with base.ouvrir() as c:
            c.execute("DELETE FROM coffre.sessions WHERE jeton = ?",
                      (hashlib.sha256(request.cookies.get("session", "").encode()).hexdigest(),))
        reponse.delete_cookie("session")
        return {"ok": True}

    @app.get("/api/config")
    def config():
        return {"demo": demo, "cle_coffre": cles.publique, "regles": regles,
                "duree_exception": duree_exception}

    @app.get("/api/moi")
    def moi(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request)
        return {k: a[k] for k in ("identifiant", "role", "service", "nom")}

    # --- Dossiers ---

    @app.post("/api/dossiers", status_code=201)
    def deposer(corps: Depot, request: Request):
        regle = regles.get(corps.service)
        with base.ouvrir() as c:
            a = acteur(c, request)
            if regle is None:
                raise Refus(404, "Service inconnu")
            d = moteur.decider_collecte(regle, a, corps.champs, corps.consentement)
            if d.autorise and corps.regle_version != regle["version"]:
                d = moteur.refus("La notice a changé : rechargez la page")
            agent = c.execute("SELECT id FROM coffre.comptes WHERE role='agent' AND service=? ORDER BY id LIMIT 1",
                              (corps.service,)).fetchone()
            if d.autorise and agent is None:
                d = moteur.refus("Aucun agent disponible dans ce service")
            t = maintenant()
            dossier = {"id": str(corps.id), "service": corps.service,
                       "pseudonyme": cles.pseudonyme(corps.service, a["id"])}
            if d.autorise:
                for v in corps.champs.values():
                    controler_valeur(v)
                if c.execute("SELECT 1 FROM dossiers WHERE id = ?", (dossier["id"],)).fetchone():
                    raise Refus(409, "Dossier déjà enregistré")
            trancher(c, a, "collecte", d, dossier, version=regle["version"], code=422)
            c.execute("INSERT INTO dossiers VALUES(?,?,?,?,?,?,?,?,?)",
                      (dossier["id"], corps.service, dossier["pseudonyme"], regle["statuts"][0], agent["id"], t,
                       t + regle["conservation_jours"] * 86400, regle["version"], int(corps.consentement)))
            for champ, v in corps.champs.items():
                ranger(c, dossier["id"], champ, v)
        return {"id": dossier["id"]}

    @app.get("/api/dossiers")
    def lister(request: Request):
        """Métadonnées seulement : un agent voit des pseudonymes et des statuts, jamais d'identité."""
        with base.ouvrir() as c:
            a = acteur(c, request)
            if a["role"] == "usager":
                p = pseudonymes(a)
                lignes = c.execute(f"SELECT * FROM dossiers WHERE pseudonyme IN ({','.join('?' * len(p))})"
                                   " ORDER BY cree_le DESC", p).fetchall()
            else:
                lignes = c.execute("SELECT * FROM dossiers WHERE service = ? ORDER BY cree_le DESC",
                                   (a["service"],)).fetchall()
        return [{**{k: l[k] for k in ("id", "service", "pseudonyme", "statut", "cree_le", "expire_le")},
                 "consentement": bool(l["consentement"]), "affecte": l["agent_id"] == a["id"],
                 "expire": l["expire_le"] <= maintenant()} for l in lignes]

    @app.post("/api/dossiers/{dossier_id}/lecture")
    def lire(dossier_id: str, corps: Lecture, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            regle, t, fin = regles[dossier["service"]], maintenant(), None
            if a["role"] == "usager":
                exiger_proprietaire(c, a, dossier, "lecture")
                d = moteur.Decision(True, "Consultation par l'usager", tuple(regle["champs"]))
            else:
                auto = c.execute("""SELECT expire_le FROM coffre.exceptions WHERE dossier_id=? AND agent_id=?
                                    AND finalite=? AND etat='acceptée' AND expire_le>? ORDER BY expire_le DESC""",
                                 (dossier_id, a["id"], corps.finalite, t)).fetchone()
                d = moteur.decider_lecture(regle, a, dossier, corps.finalite, t, auto)
                if d.autorise and regle["finalites"][corps.finalite]["exceptionnel"]:
                    fin = auto["expire_le"]
            valeurs = {}
            if d.autorise:
                for l in c.execute("""SELECT v.champ, v.iv, v.chiffre, k.enveloppe FROM valeurs v
                                      JOIN coffre.cles k USING(dossier_id, champ) WHERE dossier_id = ?""", (dossier_id,)):
                    if l["champ"] in d.champs:
                        try:
                            cle = cles.reenvelopper(l["enveloppe"], corps.cle_publique)
                        except ValueError:
                            raise Refus(422, "Clé publique invalide") from None
                        valeurs[l["champ"]] = {"iv": l["iv"], "chiffre": l["chiffre"], "cle": cle}
            trancher(c, a, "lecture", d, dossier, corps.finalite, regle["version"])
        return {"champs": valeurs, "secondes": fin - t if fin else None}

    @app.put("/api/dossiers/{dossier_id}/champs/{champ}")
    def corriger(dossier_id: str, champ: str, corps: Correction, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            regle = regles[dossier["service"]]
            exiger_proprietaire(c, a, dossier, "correction")
            if champ not in regle["champs"]:
                trancher(c, a, "correction", moteur.refus("Champ non prévu par la règle"), dossier, code=422)
            if not verifier_mot_de_passe(a["identifiant"], corps.mot_de_passe, a["empreinte"]):
                trancher(c, a, "correction", moteur.refus("Identité non confirmée"), dossier)
            controler_valeur(corps.valeur)
            trancher(c, a, "correction", moteur.Decision(True, "Identité confirmée", (champ,)), dossier,
                     version=regle["version"])
            ranger(c, dossier_id, champ, corps.valeur)
        return {"ok": True}

    @app.post("/api/dossiers/{dossier_id}/statut")
    def changer_statut(dossier_id: str, corps: Statut, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            regle = regles[dossier["service"]]
            d = moteur.decider_statut(regle, a, dossier, corps.statut, maintenant())
            trancher(c, a, "changement de statut", d, dossier, version=regle["version"])
            c.execute("UPDATE dossiers SET statut = ? WHERE id = ?", (corps.statut, dossier_id))
        return {"ok": True}

    @app.post("/api/dossiers/{dossier_id}/retrait-consentement")
    def retirer(dossier_id: str, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            exiger_proprietaire(c, a, dossier, "retrait du consentement")
            if regles[dossier["service"]]["base_juridique"]["type"] != "consentement":
                raise Refus(409, "Ce traitement ne repose pas sur le consentement")
            trancher(c, a, "retrait du consentement", moteur.Decision(True, "Accès des agents coupés"), dossier)
            c.execute("UPDATE dossiers SET consentement = 0 WHERE id = ?", (dossier_id,))
        return {"ok": True}

    @app.delete("/api/dossiers/{dossier_id}")
    def effacer(dossier_id: str, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            exiger_proprietaire(c, a, dossier, "effacement")
            trancher(c, a, "effacement", moteur.Decision(True, "Données et clés détruites"), dossier)
            detruire(c, dossier_id)
        return {"ok": True}

    # --- Accès exceptionnels : demandés par l'un, validés par l'autre, limités dans le temps ---

    @app.post("/api/exceptions", status_code=201)
    def demander(corps: DemandeException, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, corps.dossier_id)
            regle = regles[dossier["service"]]
            d = moteur.decider_demande_exception(regle, a, dossier, corps.finalite, maintenant())
            if d.autorise and c.execute("SELECT 1 FROM coffre.exceptions WHERE dossier_id=? AND agent_id=? AND "
                                        "finalite=? AND etat='en attente'",
                                        (corps.dossier_id, a["id"], corps.finalite)).fetchone():
                raise Refus(409, "Une demande est déjà en attente")
            trancher(c, a, "demande d'accès exceptionnel", d, dossier, corps.finalite, regle["version"])
            c.execute("""INSERT INTO coffre.exceptions(dossier_id, service, agent_id, finalite, justification, demande_le)
                         VALUES(?,?,?,?,?,?)""", (corps.dossier_id, dossier["service"], a["id"], corps.finalite,
                                                  corps.justification, maintenant()))
        return {"ok": True}

    @app.get("/api/exceptions")
    def lister_exceptions(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "agent", "superviseur")
            return [dict(l) for l in c.execute("""SELECT e.*, p.nom AS agent, d.pseudonyme FROM coffre.exceptions e
                JOIN coffre.comptes p ON p.id = e.agent_id JOIN dossiers d ON d.id = e.dossier_id
                WHERE e.service = ? AND (? = 'superviseur' OR e.agent_id = ?) ORDER BY e.id DESC LIMIT 50""",
                (a["service"], a["role"], a["id"]))]

    @app.post("/api/exceptions/{demande_id}/decision")
    def decider_exception(demande_id: int, corps: DecisionException, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request)
            e = c.execute("SELECT * FROM coffre.exceptions WHERE id = ?", (demande_id,)).fetchone()
            if e is None:
                raise Refus(404, "Demande introuvable")
            dossier = trouver(c, e["dossier_id"])
            d = moteur.decider_validation(a, dict(e))
            if d.autorise and e["etat"] != "en attente":
                raise Refus(409, "Demande déjà traitée")
            if d.autorise:
                champs = tuple(regles[e["service"]]["finalites"][e["finalite"]]["champs"])
                d = (moteur.Decision(True, f"Accès ouvert {duree_exception} s. Justification : {e['justification']}", champs)
                     if corps.accepter else moteur.Decision(True, "Demande rejetée par le superviseur"))
            trancher(c, a, "validation d'accès exceptionnel", d, dossier, e["finalite"])
            c.execute("UPDATE coffre.exceptions SET etat = ?, expire_le = ? WHERE id = ?",
                      ("acceptée", maintenant() + duree_exception, demande_id) if corps.accepter
                      else ("rejetée", None, demande_id))
        return {"ok": True}

    @app.post("/api/purge")
    def purger(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            lignes = [dict(l) for l in c.execute("SELECT * FROM dossiers WHERE service = ? AND expire_le <= ?",
                                                 (a["service"], maintenant()))]
            for dossier in lignes:
                trancher(c, a, "purge", moteur.Decision(True, "Durée de conservation dépassée"), dossier)
                detruire(c, dossier["id"])
        return {"supprimes": len(lignes)}

    # --- « Qui a vu mes données ? » ---

    @app.get("/api/journal")
    def journal(request: Request):
        """L'usager voit ses lignes, le superviseur celles de son service. L'intégrité porte sur le tout."""
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "superviseur")
            lignes, tete = base.lire_journal(c)
        integrite = cles.verifier_journal(lignes, tete)
        if a["role"] == "usager":
            p = set(pseudonymes(a))
            lignes = [l for l in lignes if l["pseudonyme"] in p]
        else:
            lignes = [l for l in lignes if l["service"] == a["service"]]
        return {"integrite": integrite, "entrees": [
            {k: v for k, v in l.items() if k != "sceau"} for l in reversed(lignes[-200:])]}

    # --- Attaques simulées (mode démonstration uniquement) ---

    if demo:
        @app.post("/api/demo/vol-base")
        def voler(corps: Recherche):
            """Ce qu'obtient un voleur du fichier donnees.db : on copie le vrai fichier et on le fouille."""
            with tempfile.TemporaryDirectory() as tmp:
                copie = Path(tmp) / "volee.db"
                with base.ouvrir():  # personne n'écrit pendant la copie
                    shutil.copyfile(base.chemin, copie)
                octets = copie.read_bytes()
                with closing(sqlite3.connect(copie)) as c:
                    c.row_factory = sqlite3.Row
                    lignes = [dict(l) for l in c.execute(
                        "SELECT d.pseudonyme, v.champ, v.chiffre FROM valeurs v JOIN dossiers d "
                        "ON d.id = v.dossier_id ORDER BY d.cree_le DESC LIMIT 6")]
            mot = corps.recherche.strip()
            trouves = octets.lower().count(mot.lower().encode()) if mot else None
            return {"octets": len(octets), "occurrences": trouves, "lignes": lignes}

        @app.post("/api/demo/falsifier-journal")
        def falsifier():
            """Un administrateur malveillant maquille un refus, sur une copie en mémoire."""
            with base.ouvrir() as c:
                lignes, tete = base.lire_journal(c)
            avant = cles.verifier_journal(lignes, tete)
            cible = next((l for l in reversed(lignes) if l["decision"] == "refusé"), lignes[-1] if lignes else None)
            if cible is None:
                raise Refus(409, "Le journal est vide : déposez d'abord une demande")
            original = {k: cible[k] for k in ("id", "acteur", "decision")}
            cible["acteur"], cible["decision"] = "Personne", "autorisé"
            return {"avant": avant, "original": original, "apres": cles.verifier_journal(lignes, tete)}

    if interface:
        app.mount("/", StaticFiles(directory=interface, html=True))
    return app
