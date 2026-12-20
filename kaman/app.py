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

from . import ia, moteur
from .anonymisation import anonymiser
from .base import Base, Refus
from .canal import CanalRefuse, ClientServeur
from .ca import CertificatRefuse
from .coffre import Coffre, hacher, verifier
from .demo import COMPTES, MOT_DE_PASSE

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


class Partage(Strict):
    identifiant: str = Field(max_length=64)
    champs: list[str] = Field(min_length=1, max_length=20)
    modifier: bool = False
    jours: int


# Listes fermées : contester un accès ne doit pas créer de nouvelles données personnelles.
MOTIFS_SIGNALEMENT = ["Je ne connais pas cette personne", "Je n'ai rien demandé à cette date", "Cet accès me paraît injustifié"]
REPONSES_SIGNALEMENT = ["Accès légitime, lié à la demande", "Accès injustifié, agent rappelé à l'ordre",
                        "Transmis à l'Autorité de protection des données"]


class Signalement(Strict):
    journal_id: int
    motif: str = Field(max_length=80)


class Reponse(Strict):
    reponse: str = Field(max_length=80)


class Texte(Strict):
    texte: str = Field(min_length=3, max_length=2000)


class Audit(Strict):
    finalite: str = Field(min_length=5, max_length=300)
    champs: list[str] = Field(min_length=1, max_length=12)


class DecisionException(Strict):
    accepter: bool


class Recherche(Strict):
    recherche: str = Field(default="", max_length=100)


def creer_app(donnees: Path, coffre: Path, demo: bool = False, duree_exception: int = 300,
              interface: Path | None = None, modele: ia.Modele | None = None,
              soustraitant: ClientServeur | None = None) -> FastAPI:
    regles = moteur.charger_regles(ICI / "regles")
    cles = Coffre(coffre)
    base = Base(donnees, coffre, cles)
    modele = modele or ia.Modele("http://localhost:8090")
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
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; "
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

    def partage_de(c, a, dossier_id):
        return c.execute("SELECT * FROM coffre.partages WHERE dossier_id = ? AND beneficiaire_id = ?",
                         (dossier_id, a["id"])).fetchone() if a["role"] == "usager" else None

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
        for table in ("valeurs", "coffre.cles", "coffre.exceptions", "coffre.partages", "coffre.signalements"):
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
                "duree_exception": duree_exception, "motifs_signalement": MOTIFS_SIGNALEMENT,
                "reponses_signalement": REPONSES_SIGNALEMENT,
                "mot_de_passe_demo": MOT_DE_PASSE if demo else None,
                "comptes_demo": [{"identifiant": i, "role": r} for i, r, _, _ in COMPTES] if demo else [],
                "ia": modele.disponible(), "soustraitant": soustraitant.protection if soustraitant else None}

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
                # Moindre privilège : un agent ne voit même pas l'existence des dossiers des autres.
                lignes = c.execute("""SELECT * FROM dossiers WHERE service = ? AND (? = 'superviseur' OR agent_id = ?)
                                      ORDER BY cree_le DESC""", (a["service"], a["role"], a["id"])).fetchall()
        return [{**{k: l[k] for k in ("id", "service", "pseudonyme", "statut", "cree_le", "expire_le")},
                 "consentement": bool(l["consentement"]), "affecte": l["agent_id"] == a["id"],
                 "expire": l["expire_le"] <= maintenant()} for l in lignes]

    @app.post("/api/dossiers/{dossier_id}/lecture")
    def lire(dossier_id: str, corps: Lecture, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            regle, t, fin = regles[dossier["service"]], maintenant(), None
            if a["role"] == "usager" and not proprietaire(a, dossier):
                d = moteur.decider_beneficiaire(dossier, partage_de(c, a, dossier_id), t)
            elif a["role"] == "usager":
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
            motif = "Identité confirmée"
            if not proprietaire(a, dossier):
                d = moteur.decider_beneficiaire(dossier, partage_de(c, a, dossier_id), maintenant(), champ)
                if not d.autorise:
                    trancher(c, a, "correction", d, dossier)
                motif = d.motif
            if champ not in regle["champs"]:
                trancher(c, a, "correction", moteur.refus("Champ non prévu par la règle"), dossier, code=422)
            if not verifier_mot_de_passe(a["identifiant"], corps.mot_de_passe, a["empreinte"]):
                trancher(c, a, "correction", moteur.refus("Identité non confirmée"), dossier)
            controler_valeur(corps.valeur)
            trancher(c, a, "correction", moteur.Decision(True, motif, (champ,)), dossier,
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

    # --- Partage : l'usager donne à un autre usager des droits sur ses propres données ---

    @app.post("/api/dossiers/{dossier_id}/partages", status_code=201)
    def partager(dossier_id: str, corps: Partage, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            regle, t = regles[dossier["service"]], maintenant()
            exiger_proprietaire(c, a, dossier, "partage")
            autre = c.execute("SELECT * FROM coffre.comptes WHERE identifiant = ? AND role = 'usager'",
                              (corps.identifiant,)).fetchone()
            if autre is None or autre["id"] == a["id"]:
                raise Refus(422, "Indiquez l'identifiant d'un autre usager")
            d = moteur.decider_partage(regle, dossier, corps.champs, corps.jours, t)
            if d.autorise:
                droit = "lecture et correction" if corps.modifier else "lecture"
                d = moteur.Decision(True, f"{d.motif} à {autre['identifiant']} : {droit}", d.champs)
            trancher(c, a, "partage", d, dossier, version=regle["version"], code=422)
            c.execute("""INSERT OR REPLACE INTO coffre.partages(dossier_id, proprietaire_id, beneficiaire_id, champs,
                         modifier, expire_le) VALUES(?,?,?,?,?,?)""",
                      (dossier_id, a["id"], autre["id"], ",".join(d.champs), int(corps.modifier), t + corps.jours * 86400))
        return {"ok": True}

    @app.get("/api/partages")
    def lister_partages(request: Request):
        """Ce que j'ai ouvert aux autres, et ce que les autres m'ont ouvert."""
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            lignes = [dict(l) for l in c.execute("""SELECT s.*, d.service, d.statut, p.identifiant AS proprietaire,
                b.identifiant AS beneficiaire FROM coffre.partages s JOIN dossiers d ON d.id = s.dossier_id
                JOIN coffre.comptes p ON p.id = s.proprietaire_id JOIN coffre.comptes b ON b.id = s.beneficiaire_id
                WHERE (s.proprietaire_id = ? OR s.beneficiaire_id = ?) AND s.expire_le > ?""",
                (a["id"], a["id"], maintenant()))]
        r = {"donnes": [], "recus": []}
        for l in lignes:
            r["donnes" if l["proprietaire_id"] == a["id"] else "recus"].append(
                {**{k: l[k] for k in ("id", "dossier_id", "service", "statut", "proprietaire", "beneficiaire", "expire_le")},
                 "champs": l["champs"].split(","), "modifier": bool(l["modifier"])})
        return r

    @app.delete("/api/partages/{partage_id}")
    def retirer_partage(partage_id: int, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            l = c.execute("""SELECT s.dossier_id, b.identifiant FROM coffre.partages s JOIN coffre.comptes b
                             ON b.id = s.beneficiaire_id WHERE s.id = ? AND s.proprietaire_id = ?""",
                          (partage_id, a["id"])).fetchone()
            if l is None:
                raise Refus(404, "Partage introuvable")
            trancher(c, a, "fin de partage", moteur.Decision(True, f"Accès retiré à {l['identifiant']}"),
                     trouver(c, l["dossier_id"]))
            c.execute("DELETE FROM coffre.partages WHERE id = ?", (partage_id,))
        return {"ok": True}

    # --- Signalements : l'usager conteste un accès, le superviseur doit répondre ---

    @app.get("/api/signalements")
    def lister_signalements(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "superviseur")
            lignes = [dict(l) for l in c.execute("""SELECT s.*, j.acteur, j.date, j.action, j.decision, j.pseudonyme
                FROM coffre.signalements s JOIN coffre.journal j ON j.id = s.journal_id ORDER BY s.id DESC""")]
        p = set(pseudonymes(a)) if a["role"] == "usager" else ()
        return [l for l in lignes if (l["pseudonyme"] in p if a["role"] == "usager" else l["service"] == a["service"])]

    @app.post("/api/signalements", status_code=201)
    def signaler(corps: Signalement, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            l = c.execute("SELECT * FROM coffre.journal WHERE id = ?", (corps.journal_id,)).fetchone()
            if l is None or l["dossier_id"] is None or l["pseudonyme"] not in pseudonymes(a):
                raise Refus(404, "Ligne de journal introuvable")
            if l["role"] == "usager" or corps.motif not in MOTIFS_SIGNALEMENT:
                raise Refus(422, "Signalement non recevable")
            dossier = trouver(c, l["dossier_id"])
            if c.execute("SELECT 1 FROM coffre.signalements WHERE journal_id = ?", (l["id"],)).fetchone():
                raise Refus(409, "Accès déjà signalé")
            trancher(c, a, "signalement", moteur.Decision(True, f"Ligne {l['id']} contestée : {corps.motif}"), dossier)
            c.execute("INSERT INTO coffre.signalements(journal_id, dossier_id, service, motif, cree_le) VALUES(?,?,?,?,?)",
                      (l["id"], dossier["id"], dossier["service"], corps.motif, maintenant()))
        return {"ok": True}

    @app.post("/api/signalements/{signalement_id}/reponse")
    def repondre(signalement_id: int, corps: Reponse, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            s = c.execute("SELECT * FROM coffre.signalements WHERE id = ? AND service = ?",
                          (signalement_id, a["service"])).fetchone()
            if s is None:
                raise Refus(404, "Signalement introuvable")
            if s["reponse"] or corps.reponse not in REPONSES_SIGNALEMENT:
                raise Refus(409, "Réponse déjà donnée ou non prévue")
            trancher(c, a, "réponse à un signalement", moteur.Decision(True, corps.reponse), trouver(c, s["dossier_id"]))
            c.execute("UPDATE coffre.signalements SET reponse = ?, repondu_le = ? WHERE id = ?",
                      (corps.reponse, maintenant(), signalement_id))
        return {"ok": True}

    # --- Sous-traitant : uniquement des effectifs anonymisés ---

    ENVOI = "envoi de statistiques anonymisées"

    def preparer_lot(c, service):
        return anonymiser(c, cles, regles[service], maintenant())

    @app.get("/api/sous-traitance")
    def apercu(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            return {"lot": preparer_lot(c, a["service"]), "protection": soustraitant.protection if soustraitant else None}

    @app.post("/api/sous-traitance")
    def envoyer(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            if soustraitant is None:
                raise Refus(409, "Aucun sous-traitant configuré (option --sous-traitant)")
            regle, lot = regles[a["service"]], preparer_lot(c, a["service"])
            champs = tuple(regle["sous_traitance"]["champs"])
            trancher(c, a, ENVOI, moteur.Decision(
                True, f"Effectifs sans identité ni pseudonyme, vers : {regle['sous_traitance']['destinataire']}", champs),
                version=regle["version"])
        try:  # hors transaction : un sous-traitant lent ne bloque pas la base
            statut, r = soustraitant.post("/lots", lot)
        except (OSError, ValueError, CanalRefuse, CertificatRefuse) as e:
            raise Refus(502, f"Sous-traitant injoignable ou refusé : {e}") from None
        if statut != 200:
            raise Refus(502, f"Lot refusé par le sous-traitant ({statut})")
        return {"lot": lot, "reponse": r, "protection": soustraitant.protection,
                "trame": soustraitant.trames[0] if demo and soustraitant.trames else None}

    # --- Agent IA : chaque intervention est demandée par une personne habilitée et journalisée ---

    def noter_ia(c, demandeur, tache, resultat):
        robot = {"nom": "Agent IA", "identifiant": "agent-ia", "role": "agent_ia", "service": demandeur["service"]}
        par = demandeur["nom"] or "un usager"
        base.journaliser(c, maintenant(), robot, tache, moteur.Decision(
            True, f"À la demande de {par}. Rédaction : {resultat['redacteur']}"))

    def ouvrir_tache(c, request, tache):
        return acteur(c, request, *ia.TACHES[tache])

    @app.post("/api/ia/pseudonymiser")
    def ia_pseudonymiser(corps: Texte, request: Request):
        with base.ouvrir() as c:
            a = ouvrir_tache(c, request, "pseudonymisation")
        r = ia.pseudonymiser(modele, corps.texte)
        with base.ouvrir() as c:
            noter_ia(c, a, "pseudonymisation", r)
        return r

    @app.post("/api/ia/journal")
    def ia_journal(request: Request):
        with base.ouvrir() as c:
            a = ouvrir_tache(c, request, "analyse du journal")
            lignes = visibles(c, a)[0]
        r = ia.analyser_journal(modele, lignes, a["role"] == "usager")
        with base.ouvrir() as c:
            noter_ia(c, a, "analyse du journal", r)
        return r

    @app.post("/api/ia/rapport")
    def ia_rapport(corps: Texte, request: Request):
        with base.ouvrir() as c:
            a = ouvrir_tache(c, request, "rapport")
        service, t = a["service"], maintenant()

        def executer(outil):
            with base.ouvrir() as c:
                def compter(sql, *valeurs):
                    return {l[0]: l[1] for l in c.execute(sql, valeurs)}
                if outil == "statistiques":
                    return preparer_lot(c, service)["tableaux"]
                if outil == "activite":
                    return compter("SELECT 'opérations de ' || action || CASE decision WHEN 'refusé' THEN ' bloquées' ELSE ' réalisées' END, COUNT(*) FROM coffre.journal WHERE service = ? GROUP BY 1",
                                   service)
                if outil == "echeances":
                    return {"dossiers_echus_a_purger": c.execute(
                        "SELECT COUNT(*) FROM dossiers WHERE service=? AND expire_le<=?", (service, t)).fetchone()[0],
                        "echeance_sous_30_jours": c.execute(
                        "SELECT COUNT(*) FROM dossiers WHERE service=? AND expire_le>? AND expire_le<=?",
                        (service, t, t + 30 * 86400)).fetchone()[0]}
                return {"partages_actifs": c.execute(
                    "SELECT COUNT(*) FROM coffre.partages s JOIN dossiers d ON d.id=s.dossier_id WHERE d.service=? AND s.expire_le>?",
                    (service, t)).fetchone()[0],
                    "acces_exceptionnels": compter("SELECT etat, COUNT(*) FROM coffre.exceptions WHERE service=? GROUP BY 1", service)}

        question = ia.pseudonymiser(modele, corps.texte)["texte"]
        r = ia.rapport(modele, question, executer)
        with base.ouvrir() as c:
            noter_ia(c, a, "rapport", r)
        return r

    @app.post("/api/ia/audit")
    def ia_audit(corps: Audit, request: Request):
        with base.ouvrir() as c:
            a = ouvrir_tache(c, request, "audit de minimisation")
        champs = list(dict.fromkeys(x.strip()[:60] for x in corps.champs if x.strip()))
        if not champs:
            raise Refus(422, "Indiquez au moins un champ")
        r = ia.auditer(modele, corps.finalite, champs)
        with base.ouvrir() as c:
            noter_ia(c, a, "audit de minimisation", r)
        return r

    # --- Accès exceptionnels : demandés par l'un, validés par l'autre, limités dans le temps ---

    @app.post("/api/exceptions", status_code=201)
    def demander(corps: DemandeException, request: Request):
        with base.ouvrir() as c:
            acteur(c, request, "agent")
        # L'agent IA masque noms et numéros avant l'enregistrement : le journal n'en contient pas.
        masque = ia.pseudonymiser(modele, corps.justification)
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
                                                  masque["texte"], maintenant()))
            if masque["masques"]:
                noter_ia(c, a, "pseudonymisation", masque)
        return {"ok": True, "justification": masque["texte"], "masques": masque["masques"]}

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

    def visibles(c, a):
        lignes, tete = base.lire_journal(c)
        integrite = cles.verifier_journal(lignes, tete)
        if a["role"] == "usager":
            p = set(pseudonymes(a))
            depuis = {}  # premier dépôt dans chaque service : les envois suivants concernent aussi l'usager
            for l in lignes:
                if l["pseudonyme"] in p:
                    depuis.setdefault(l["service"], l["id"])
            return [l for l in lignes if l["pseudonyme"] in p
                    or (l["action"] == ENVOI and l["id"] > depuis.get(l["service"], len(lignes)))], integrite
        return [l for l in lignes if l["service"] == a["service"]], integrite

    @app.get("/api/journal")
    def journal(request: Request):
        """L'usager voit ses lignes, le superviseur celles de son service. L'intégrité porte sur le tout."""
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "superviseur")
            lignes, integrite = visibles(c, a)
        return {"integrite": integrite, "entrees": [
            {**{k: v for k, v in l.items() if k != "sceau"},
             "vous": a["role"] == l["role"] == "usager" and l["acteur"] == a["identifiant"]}
            for l in reversed(lignes[-200:])]}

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

        @app.post("/api/demo/dossier-d-un-autre")
        def dossier_d_un_autre(request: Request):
            """Suppose que l'agent a obtenu l'identifiant d'un dossier qui ne lui est pas affecté."""
            with base.ouvrir() as c:
                a = acteur(c, request, "agent")
                l = c.execute("SELECT id, pseudonyme FROM dossiers WHERE agent_id != ? ORDER BY cree_le DESC LIMIT 1",
                              (a["id"],)).fetchone()
            if l is None:
                raise Refus(409, "Aucun dossier d'un autre agent")
            return dict(l)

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
