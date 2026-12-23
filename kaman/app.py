"""API Kaman. En local, sert aussi l'interface (dépôt kaman-frontend, dossier dist/) sur la même origine."""
import base64
import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import psycopg
from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from psycopg.types.json import Json
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import ia, moteur
from .anonymisation import anonymiser
from .base import Base, Refus
from .ca import CertificatRefuse
from .canal import CanalRefuse, ClientServeur
from .coffre import Coffre, hacher, verifier
from .demo import COMPTES, MOT_DE_PASSE, garnir

ICI = Path(__file__).parent
VERSION = "4.0"
DUREE_SESSION = 3600
ESSAIS_MAX, BLOCAGE = 5, 60
DUREE_TEMPORAIRE = 24 * 3600
DUREES_CONSENTEMENT = (5, 15, 60)  # minutes, au choix de la personne concernée
EMPREINTE_FACTICE = hacher("compte inexistant")
SYSTEME = {"nom": "Système Kaman", "identifiant": "systeme", "role": "systeme", "service": None}
COMPTES_DEMO = {identifiant for identifiant, *_ in COMPTES}


def maintenant() -> int:
    return int(time.time())


def empreinte_jeton(jeton: str) -> str:
    return hashlib.sha256(jeton.encode()).hexdigest()


def duree_lisible(secondes: int) -> str:
    return f"{secondes // 60} min" if secondes >= 60 and secondes % 60 == 0 else f"{secondes} s"


@dataclass
class Config:
    base: str                          # adresse PostgreSQL
    coffre: Coffre
    demo: bool = False
    duree_exception: int = 300
    interface: Path | None = None
    modele: ia.Modele | None = None
    soustraitant: ClientServeur | None = None
    lots_soustraitant: object | None = None  # stockage du sous-traitant hébergé à côté (démonstration)
    origines: tuple = ()               # origines admises en plus de la sienne (interface hébergée ailleurs)
    secret_taches: str | None = None   # jeton du planificateur (CRON_SECRET)
    hebergement: str = "local"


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
    mineur: bool = False
    tuteur: str | None = Field(default=None, max_length=64)


class Publication(Strict):
    regle: dict


class NouvelleStructure(Strict):
    service: str = Field(pattern=r"^[a-z][a-z0-9_]{2,30}$")
    libelle: str = Field(min_length=3, max_length=120)
    responsable: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=300)
    categorie: str = Field(default="", max_length=60)
    superviseur: str = Field(pattern=r"^[a-z0-9._-]{3,32}$")
    nom_superviseur: str = Field(min_length=2, max_length=80)


class NouvelAgent(Strict):
    identifiant: str = Field(pattern=r"^[a-z0-9._-]{3,32}$")
    nom: str = Field(min_length=2, max_length=80)


class Requete(Strict):
    service: str = Field(max_length=40)
    type: str = Field(max_length=20)
    precision: str = Field(default="", max_length=300)


class ReponseRequete(Strict):
    etat: str = Field(max_length=20)
    reponse: str = Field(min_length=5, max_length=600)


class Accord(Strict):
    accepter: bool


class ChangementMotDePasse(Strict):
    ancien: str = Field(max_length=200)
    nouveau: str = Field(min_length=12, max_length=200)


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
    minutes: int | None = None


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


class Recherche(Strict):
    recherche: str = Field(default="", max_length=100)


class Suspension(Strict):
    suspendre: bool


class SuspensionStructure(Strict):
    suspendre: bool
    motif: str = Field(default="", max_length=300)


# Ce que copie un voleur : tout, sauf les jetons de session (de toute façon hachés).
TABLES_VOLEES = ("donnees.dossiers", "donnees.valeurs", "coffre.comptes", "coffre.cles", "coffre.exceptions",
                 "coffre.partages", "coffre.signalements", "coffre.journal", "coffre.tete", "coffre.lots")


# Droits de la personne concernée (loi n° 2024/017, titre III). Délai indicatif : à fixer par voie réglementaire.
TYPES_REQUETE = {"acces": "Accès et copie de mes données (art. 39)", "rectification": "Rectification (art. 42)",
                 "effacement": "Effacement (art. 37 et 38)", "opposition": "Opposition (art. 40)",
                 "portabilite": "Portabilité (art. 43)"}
DELAI_REQUETE = 30 * 86400


def version_suivante(v: str) -> str:
    try:
        majeure, mineure = v.split(".")
        return f"{int(majeure)}.{int(mineure) + 1}"
    except ValueError:
        return f"{v}.1"


def modele_formulaire(n: NouvelleStructure) -> dict:
    """Formulaire de départ d'une nouvelle structure : minimal, à enrichir par son superviseur."""
    return {"service": n.service, "version": "1.0", "libelle": n.libelle, "responsable": n.responsable,
            "description": n.description, "categorie": n.categorie,
            "base_juridique": {"type": "consentement", "libelle": "Consentement de la personne", "reference": "Loi n° 2024/017, art. 9 (1)"},
            "conservation_jours": 90,
            "champs": {"nom": {"libelle": "Nom complet", "type": "texte", "section": "Vous"},
                       "contact": {"libelle": "Téléphone", "type": "telephone", "section": "Vous"},
                       "objet": {"libelle": "Objet de la demande", "type": "choix", "section": "Votre demande",
                                 "choix": ["Information", "Rendez-vous", "Autre demande"]}},
            "finalites": {"traiter_demande": {"libelle": "Traiter la demande", "champs": ["objet"], "exceptionnel": False},
                          "contacter_usager": {"libelle": "Contacter l'usager", "champs": ["nom", "contact"], "exceptionnel": "usager"}},
            "statuts": ["en attente", "traité", "clôturé"],
            "sous_traitance": {"destinataire": "Prestataire de statistiques (fictif)", "finalite": "Statistiques", "champs": ["objet"], "seuil": 5},
            "partage_max_jours": 30}


def creer_app(config: Config) -> FastAPI:
    depart = moteur.charger_regles(ICI / "regles")
    regles: dict = {}  # formulaires en vigueur, publiés par les structures (table donnees.formulaires)
    repere_regles = {"valeur": None}
    cles = config.coffre
    base = Base(config.base, cles)

    def actualiser_regles(c):
        """Recharge les formulaires si une structure en a publié un nouveau (une requête légère à chaque appel)."""
        r = c.execute("SELECT coalesce(max(id), 0) AS m, count(*) AS n FROM donnees.formulaires").fetchone()
        if r["n"] == 0:
            for regle in depart.values():
                c.execute("""INSERT INTO donnees.formulaires(service, version, regle, publie_le, publie_par)
                             VALUES(%s, %s, %s, %s, 'Kaman') ON CONFLICT DO NOTHING""",
                          (regle["service"], regle["version"], Json(regle), maintenant()))
            r = c.execute("SELECT coalesce(max(id), 0) AS m, count(*) AS n FROM donnees.formulaires").fetchone()
        if (r["m"], r["n"]) != repere_regles["valeur"]:
            lignes = c.execute("""SELECT DISTINCT ON (service) service, regle FROM donnees.formulaires
                                  ORDER BY service, id DESC""").fetchall()
            nouvelles = {l["service"]: moteur.valider_regle(l["regle"], l["service"]) for l in lignes}
            regles.clear()
            regles.update(nouvelles)
            repere_regles["valeur"] = (r["m"], r["n"])

    def rafraichir():
        with base.ouvrir() as c:
            c.execute("SELECT pg_advisory_xact_lock(7005)")
            actualiser_regles(c)

    rafraichir()
    modele = config.modele or ia.Modele.absent()
    soustraitant, demo, duree_exception = config.soustraitant, config.demo, config.duree_exception
    origines = set(config.origines)

    app = FastAPI(title="Kaman", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.base, app.state.regles, app.state.config = base, regles, config

    @app.middleware("http")
    async def entetes(request: Request, suite):
        origine = request.headers.get("origin")
        if (request.method not in ("GET", "HEAD") and origine and origine not in origines
                and urlsplit(origine).netloc != request.headers.get("host")):
            return JSONResponse({"erreur": "Origine refusée"}, 403)
        if request.url.path.startswith("/api/"):
            await run_in_threadpool(rafraichir)
        reponse = await suite(request)
        reponse.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; "
            "font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["Referrer-Policy"] = "no-referrer"
        reponse.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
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

    def suspendre(c, compte, motif, par=SYSTEME):
        """Suspend un compte : sessions fermées, accès exceptionnels en cours refermés."""
        c.execute("UPDATE coffre.comptes SET etat = 'suspendu' WHERE id = %s", (compte["id"],))
        c.execute("DELETE FROM coffre.sessions WHERE compte_id = %s", (compte["id"],))
        c.execute("""UPDATE coffre.exceptions SET etat = 'révoquée', expire_le = %s
                     WHERE agent_id = %s AND etat IN ('en attente', 'acceptée')""", (maintenant(), compte["id"]))
        base.journaliser(c, maintenant(), par, "suspension de compte",
                         moteur.Decision(True, f"Compte {compte['identifiant']} : {motif}"))

    def regulariser(c):
        """Suspend les comptes dont le mot de passe temporaire a expiré (sans attendre qu'ils se connectent)."""
        for l in c.execute("""SELECT * FROM coffre.comptes WHERE etat = 'actif' AND temporaire_jusqu_au IS NOT NULL
                              AND temporaire_jusqu_au <= %s FOR UPDATE""", (maintenant(),)).fetchall():
            suspendre(c, l, "mot de passe temporaire expiré")

    def suspendue(c, service):
        return c.execute("SELECT * FROM coffre.structures WHERE service = %s", (service,)).fetchone() if service else None

    def acteur(c, request: Request, *roles, malgre_suspension=False):
        jeton = empreinte_jeton(request.cookies.get("session", ""))
        l = c.execute("""SELECT p.* FROM coffre.sessions s JOIN coffre.comptes p ON p.id = s.compte_id
                         WHERE s.jeton = %s AND s.expire_le > %s""", (jeton, maintenant())).fetchone()
        if l is None:
            raise Refus(401, "Connexion requise")
        if l["etat"] != "actif":
            raise Refus(403, "Compte suspendu : contactez l'administrateur sécurité")
        if l["temporaire_jusqu_au"] and l["temporaire_jusqu_au"] <= maintenant():
            suspendre(c, l, "mot de passe temporaire expiré")
            raise Refus(401, "Mot de passe temporaire expiré : compte suspendu")
        if roles and l["role"] not in roles:
            raise Refus(403, "Action non prévue pour votre rôle")
        if l["role"] in ("agent", "superviseur") and not malgre_suspension and (s := suspendue(c, l["service"])):
            raise Refus(403, f"Structure suspendue par l'administration Kaman : {s['motif']}")
        a = dict(l)
        # Autorité parentale (art. 9 (3)) : un parent agit aussi sur les dossiers de ses enfants rattachés.
        a["enfants"] = c.execute("""SELECT id, identifiant FROM coffre.comptes WHERE tuteur_id = %s
                                    AND tutelle = 'acceptée' AND etat = 'actif'""", (a["id"],)).fetchall() if a["role"] == "usager" else []
        return a

    def titulaires(a) -> dict:
        """Pseudonyme -> titulaire (« vous » ou l'enfant), pour l'usager et ses enfants rattachés."""
        gens = [(a["id"], None), *[(e["id"], e["identifiant"]) for e in a.get("enfants", [])]]
        return {cles.pseudonyme(s, i): nom for s in regles for i, nom in gens}

    def trouver(c, dossier_id):
        l = c.execute("SELECT * FROM donnees.dossiers WHERE id = %s", (dossier_id,)).fetchone()
        if l is None:
            raise Refus(404, "Dossier introuvable")
        return dict(l)

    def proprietaire(a, dossier) -> bool:
        return a["role"] == "usager" and dossier["pseudonyme"] in titulaires(a)

    def pseudonymes(a) -> list:
        return list(titulaires(a))

    def dossier_d_enfant(a, dossier) -> bool:
        return a["role"] == "usager" and titulaires(a).get(dossier["pseudonyme"]) is not None

    def trancher(c, a, action, d, dossier=None, finalite="", version="", code=403):
        """Journalise la décision, puis arrête l'opération si elle est refusée."""
        base.journaliser(c, maintenant(), a, action, d, dossier, finalite, version)
        if not d.autorise:
            raise Refus(code, d.motif)

    def partage_de(c, a, dossier_id):
        return c.execute("SELECT * FROM coffre.partages WHERE dossier_id = %s AND beneficiaire_id = %s",
                         (dossier_id, a["id"])).fetchone() if a["role"] == "usager" else None

    def exiger_proprietaire(c, a, dossier, action):
        if not proprietaire(a, dossier):
            trancher(c, a, action, moteur.refus("Ce dossier ne vous appartient pas"), dossier)

    def verifier_mot_de_passe(c, identifiant, mot_de_passe, empreinte):
        """Vrai si le mot de passe est bon ; bloque une minute après cinq échecs (compté en base, tous serveurs)."""
        t = maintenant()
        echecs = c.execute("SELECT count(*) AS n FROM coffre.essais WHERE identifiant = %s AND date > %s",
                           (identifiant, t - BLOCAGE)).fetchone()["n"]
        if echecs >= ESSAIS_MAX:
            raise Refus(429, "Trop d'essais : patientez une minute")
        if verifier(mot_de_passe, empreinte):
            c.execute("DELETE FROM coffre.essais WHERE identifiant = %s", (identifiant,))
            return True
        c.execute("DELETE FROM coffre.essais WHERE date <= %s", (t - BLOCAGE,))
        c.execute("INSERT INTO coffre.essais VALUES(%s, %s)", (identifiant, t))
        return False

    def ouvrir_session(c, compte, reponse: Response):
        jeton = secrets.token_urlsafe(32)
        c.execute("DELETE FROM coffre.sessions WHERE expire_le <= %s", (maintenant(),))
        c.execute("INSERT INTO coffre.sessions VALUES(%s, %s, %s)",
                  (empreinte_jeton(jeton), compte["id"], maintenant() + DUREE_SESSION))
        reponse.set_cookie("session", jeton, max_age=DUREE_SESSION, httponly=True, secure=True, samesite="strict")

    def controler_valeur(v: Valeur):
        try:
            iv = base64.b64decode(v.iv, validate=True)
            base64.b64decode(v.chiffre, validate=True)
            cles.verifier_enveloppe(v.cle)
        except ValueError:
            raise Refus(422, "Chiffrement invalide") from None
        if len(iv) != 12:
            raise Refus(422, "Chiffrement invalide")

    def ranger(c, dossier_id, champ, v: Valeur, origine="usager", modifie_le=None):
        c.execute("""INSERT INTO donnees.valeurs(dossier_id, champ, iv, chiffre, origine, modifie_le)
                     VALUES(%s, %s, %s, %s, %s, %s) ON CONFLICT (dossier_id, champ)
                     DO UPDATE SET iv = EXCLUDED.iv, chiffre = EXCLUDED.chiffre, origine = EXCLUDED.origine,
                                   modifie_le = EXCLUDED.modifie_le""",
                  (dossier_id, champ, v.iv, v.chiffre, origine, modifie_le))
        c.execute("""INSERT INTO coffre.cles VALUES(%s, %s, %s) ON CONFLICT (dossier_id, champ)
                     DO UPDATE SET enveloppe = EXCLUDED.enveloppe""", (dossier_id, champ, v.cle))

    def detruire(c, dossier_id):
        for table in ("donnees.valeurs", "coffre.cles", "coffre.exceptions", "coffre.partages", "coffre.signalements"):
            c.execute(f"DELETE FROM {table} WHERE dossier_id = %s", (dossier_id,))
        c.execute("DELETE FROM donnees.dossiers WHERE id = %s", (dossier_id,))

    def proteger_demo(compte):
        if demo and compte["identifiant"] in COMPTES_DEMO:
            raise Refus(409, "Compte de démonstration partagé : il reste tel quel pour tous les visiteurs")

    # --- Comptes ---

    @app.post("/api/inscription", status_code=201)
    def inscription(corps: Inscription):
        with base.ouvrir() as c:
            tuteur = None
            if corps.mineur:
                # Art. 9 (3) : le consentement d'un mineur n'est valable qu'appuyé par celui d'un parent.
                tuteur = c.execute("""SELECT id FROM coffre.comptes WHERE identifiant = %s AND role = 'usager'
                                      AND NOT mineur AND etat = 'actif'""", ((corps.tuteur or "").strip().lower(),)).fetchone()
                if tuteur is None:
                    raise Refus(422, "Indiquez l'identifiant Kaman d'un parent ou de votre représentant légal")
            try:
                c.execute("""INSERT INTO coffre.comptes(identifiant, empreinte, role, cree_le, mineur, tuteur_id, tutelle)
                             VALUES(%s, %s, 'usager', %s, %s, %s, %s)""",
                          (corps.identifiant, hacher(corps.mot_de_passe), maintenant(), corps.mineur,
                           tuteur["id"] if tuteur else None, "en attente" if tuteur else None))
            except psycopg.errors.UniqueViolation:
                raise Refus(409, "Identifiant déjà pris") from None
        return {"ok": True, "tutelle": "en attente" if corps.mineur else None}

    @app.post("/api/connexion")
    def connexion(corps: Connexion, reponse: Response):
        with base.ouvrir() as c:
            regulariser(c)
            l = c.execute("SELECT * FROM coffre.comptes WHERE identifiant = %s", (corps.identifiant,)).fetchone()
            bon = verifier_mot_de_passe(c, corps.identifiant, corps.mot_de_passe,
                                        l["empreinte"] if l else EMPREINTE_FACTICE)
            if not (l and bon):
                raise Refus(401, "Identifiant ou mot de passe incorrect")
            if l["etat"] != "actif" and l["temporaire_jusqu_au"] and l["temporaire_jusqu_au"] <= maintenant():
                raise Refus(403, "Mot de passe temporaire expiré : compte suspendu. Contactez l'administrateur sécurité.")
            if l["etat"] != "actif":
                raise Refus(403, "Compte suspendu : contactez l'administrateur sécurité")
            ouvrir_session(c, l, reponse)
            c.execute("UPDATE coffre.comptes SET derniere_connexion = %s WHERE id = %s", (maintenant(), l["id"]))
        return {"ok": True, "doit_changer": l["temporaire_jusqu_au"] is not None}

    @app.post("/api/deconnexion")
    def deconnexion(request: Request, reponse: Response):
        with base.ouvrir() as c:
            c.execute("DELETE FROM coffre.sessions WHERE jeton = %s",
                      (empreinte_jeton(request.cookies.get("session", "")),))
        reponse.delete_cookie("session", secure=True, httponly=True, samesite="strict")
        return {"ok": True}

    @app.post("/api/moi/mot-de-passe")
    def changer_mot_de_passe(corps: ChangementMotDePasse, request: Request, reponse: Response):
        with base.ouvrir() as c:
            a = acteur(c, request)
            proteger_demo(a)
            if not verifier_mot_de_passe(c, a["identifiant"], corps.ancien, a["empreinte"]):
                raise Refus(403, "Mot de passe actuel incorrect")
            if corps.nouveau == corps.ancien:
                raise Refus(422, "Choisissez un mot de passe différent de l'actuel")
            c.execute("UPDATE coffre.comptes SET empreinte = %s, temporaire_jusqu_au = NULL WHERE id = %s",
                      (hacher(corps.nouveau), a["id"]))
            c.execute("DELETE FROM coffre.sessions WHERE compte_id = %s", (a["id"],))
            base.journaliser(c, maintenant(), a, "changement de mot de passe",
                             moteur.Decision(True, "Mot de passe changé, autres sessions fermées"))
            ouvrir_session(c, a, reponse)
        return {"ok": True}

    def suspensions():
        with base.ouvrir() as c:
            return {l["service"]: l["motif"] for l in c.execute("SELECT service, motif FROM coffre.structures")}

    @app.get("/api/config")
    def config_publique():
        return {"version": VERSION, "demo": demo, "hebergement": config.hebergement, "cle_coffre": cles.publique,
                "regles": regles, "duree_exception": duree_exception, "durees_consentement": DUREES_CONSENTEMENT,
                "motifs_signalement": MOTIFS_SIGNALEMENT, "reponses_signalement": REPONSES_SIGNALEMENT,
                "mot_de_passe_demo": MOT_DE_PASSE if demo else None,
                "comptes_demo": [{"identifiant": i, "role": r, "service": s, "nom": n} for i, r, s, n in COMPTES]
                if demo else [], "types_requete": TYPES_REQUETE, "delai_requete_jours": DELAI_REQUETE // 86400,
                "ia": modele.disponible(), "soustraitant": soustraitant.protection if soustraitant else None,
                "suspendues": suspensions()}

    @app.get("/api/moi")
    def moi(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, malgre_suspension=True)
            s = suspendue(c, a["service"]) if a["role"] in ("agent", "superviseur") else None
            tuteur = c.execute("SELECT identifiant FROM coffre.comptes WHERE id = %s", (a["tuteur_id"],)).fetchone() \
                if a["tuteur_id"] else None
        return {**{k: a[k] for k in ("identifiant", "role", "service", "nom", "temporaire_jusqu_au", "mineur", "tutelle")},
                "tuteur": tuteur["identifiant"] if tuteur else None, "enfants": [e["identifiant"] for e in a["enfants"]],
                "doit_changer": a["temporaire_jusqu_au"] is not None,
                "compte_demo": demo and a["identifiant"] in COMPTES_DEMO,
                "structure_suspendue": {"motif": s["motif"], "depuis": s["depuis"]} if s else None}

    @app.get("/api/session")
    def session(request: Request):
        """Comme /api/moi, mais répond toujours 200 : {"moi": null} si personne n'est connecté."""
        try:
            return {"moi": moi(request)}
        except Refus as e:
            if e.code == 401:
                return {"moi": None, "raison": e.message}
            raise

    @app.get("/api/sante")
    def sante():
        with base.ouvrir() as c:
            c.execute("SELECT 1")
        return {"ok": True, "version": VERSION}

    # --- Dossiers ---

    @app.post("/api/dossiers", status_code=201)
    def deposer(corps: Depot, request: Request):
        regle = regles.get(corps.service)
        with base.ouvrir() as c:
            a = acteur(c, request)
            if regle is None:
                raise Refus(404, "Service inconnu")
            d = moteur.decider_collecte(regle, a, corps.champs, corps.consentement)
            if d.autorise and suspendue(c, corps.service):
                d = moteur.refus("Structure suspendue par l'administration Kaman : elle ne reçoit plus de dossiers")
            if d.autorise and corps.regle_version != regle["version"]:
                d = moteur.refus("Le formulaire a changé : rechargez la page")
            if d.autorise and a["mineur"] and a["tutelle"] != "acceptée":
                d = moteur.refus("Personne mineure : un parent doit d'abord accepter le rattachement (art. 9 (3))")
            # L'agent le moins chargé du service reçoit le dossier.
            agent = c.execute("""SELECT p.id FROM coffre.comptes p LEFT JOIN donnees.dossiers d
                                 ON d.agent_id = p.id AND d.statut = %s
                                 WHERE p.role = 'agent' AND p.service = %s AND p.etat = 'actif'
                                 GROUP BY p.id ORDER BY count(d.id), p.id LIMIT 1""",
                              (regle["statuts"][0], corps.service)).fetchone()
            if d.autorise and agent is None:
                d = moteur.refus("Aucun agent disponible dans ce service")
            t = maintenant()
            dossier = {"id": str(corps.id), "service": corps.service,
                       "pseudonyme": cles.pseudonyme(corps.service, a["id"])}
            if d.autorise:
                for v in corps.champs.values():
                    controler_valeur(v)
                if c.execute("SELECT 1 FROM donnees.dossiers WHERE id = %s", (dossier["id"],)).fetchone():
                    raise Refus(409, "Dossier déjà enregistré")
            trancher(c, a, "collecte", d, dossier, version=regle["version"], code=422)
            c.execute("""INSERT INTO donnees.dossiers(id, service, pseudonyme, statut, agent_id, cree_le, expire_le,
                         regle_version, consentement, accord_parental) VALUES(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                      (dossier["id"], corps.service, dossier["pseudonyme"], regle["statuts"][0], agent["id"], t,
                       t + regle["conservation_jours"] * 86400, regle["version"], corps.consentement,
                       "en attente" if a["mineur"] else None))
            for champ, v in corps.champs.items():
                ranger(c, dossier["id"], champ, v)
        return {"id": dossier["id"]}

    @app.get("/api/dossiers")
    def lister(request: Request):
        """Métadonnées seulement : un agent voit des pseudonymes et des statuts, jamais d'identité."""
        t = maintenant()
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "agent", "superviseur")
            if a["role"] == "usager":
                lignes = c.execute("SELECT * FROM donnees.dossiers WHERE pseudonyme = ANY(%s) ORDER BY cree_le DESC",
                                   (pseudonymes(a),)).fetchall()
            else:
                # Moindre privilège : un agent ne voit même pas l'existence des dossiers des autres.
                lignes = c.execute("""SELECT * FROM donnees.dossiers WHERE service = %s
                                      AND (%s = 'superviseur' OR agent_id = %s) ORDER BY cree_le DESC""",
                                   (a["service"], a["role"], a["id"])).fetchall()
            ids = [l["id"] for l in lignes]
            activite = {l["dossier_id"]: l for l in c.execute(
                """SELECT dossier_id,
                     count(*) FILTER (WHERE action = 'lecture' AND decision = 'autorisé'
                                      AND NOT (role = 'usager' AND acteur = %s)) AS lectures,
                     count(*) FILTER (WHERE decision = 'refusé' AND NOT (role = 'usager' AND acteur = %s)) AS tentatives,
                     max(date) FILTER (WHERE NOT (role = 'usager' AND acteur = %s)) AS activite
                   FROM coffre.journal WHERE dossier_id = ANY(%s) GROUP BY dossier_id""",
                (a["identifiant"], a["identifiant"], a["identifiant"], ids))}
            demandes = {}
            for e in c.execute("""SELECT DISTINCT ON (dossier_id, finalite) dossier_id, finalite, etat, expire_le, valideur
                                  FROM coffre.exceptions WHERE dossier_id = ANY(%s) AND (%s OR agent_id = %s)
                                  ORDER BY dossier_id, finalite, id DESC""",
                               (ids, a["role"] != "agent", a["id"])):
                actif = e["etat"] == "acceptée" and (e["expire_le"] or 0) > t
                demandes.setdefault(e["dossier_id"], []).append(
                    {"finalite": e["finalite"], "etat": "expirée" if e["etat"] == "acceptée" and not actif else e["etat"],
                     "expire_le": e["expire_le"], "valideur": e["valideur"]})
        vides = {"lectures": 0, "tentatives": 0, "activite": None}
        qui = titulaires(a) if a["role"] == "usager" else {}
        return [{**{k: l[k] for k in ("id", "service", "pseudonyme", "statut", "cree_le", "expire_le", "consentement",
                                      "accord_parental")}, "titulaire": qui.get(l["pseudonyme"]),
                 "affecte": l["agent_id"] == a["id"], "expire": l["expire_le"] <= t,
                 **{k: activite.get(l["id"], vides)[k] for k in vides},
                 "demandes": demandes.get(l["id"], [])} for l in lignes]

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
                auto = c.execute("""SELECT expire_le FROM coffre.exceptions WHERE dossier_id = %s AND agent_id = %s
                                    AND finalite = %s AND etat = 'acceptée' AND expire_le > %s
                                    ORDER BY expire_le DESC LIMIT 1""",
                                 (dossier_id, a["id"], corps.finalite, t)).fetchone()
                d = moteur.decider_lecture(regle, a, dossier, corps.finalite, t, auto)
                if d.autorise and regle["finalites"][corps.finalite]["exceptionnel"]:
                    fin = auto["expire_le"]
            valeurs = {}
            if d.autorise:
                for l in c.execute("""SELECT v.champ, v.iv, v.chiffre, v.origine, v.modifie_le, k.enveloppe FROM donnees.valeurs v
                                      JOIN coffre.cles k USING (dossier_id, champ) WHERE dossier_id = %s""", (dossier_id,)):
                    if l["champ"] in d.champs:
                        try:
                            cle = cles.reenvelopper(l["enveloppe"], corps.cle_publique)
                        except ValueError:
                            raise Refus(422, "Clé publique invalide") from None
                        valeurs[l["champ"]] = {"iv": l["iv"], "chiffre": l["chiffre"], "cle": cle,
                                               "origine": l["origine"], "modifie_le": l["modifie_le"]}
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
            if not verifier_mot_de_passe(c, a["identifiant"], corps.mot_de_passe, a["empreinte"]):
                trancher(c, a, "correction", moteur.refus("Identité non confirmée"), dossier)
            controler_valeur(corps.valeur)
            trancher(c, a, "correction", moteur.Decision(True, motif, (champ,)), dossier, version=regle["version"])
            origine = ("parent" if titulaires(a).get(dossier["pseudonyme"]) else "usager") if proprietaire(a, dossier) \
                else "personne de confiance"
            ranger(c, dossier_id, champ, corps.valeur, origine, maintenant())
        return {"ok": True}

    @app.post("/api/dossiers/{dossier_id}/statut")
    def changer_statut(dossier_id: str, corps: Statut, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            regle = regles[dossier["service"]]
            d = moteur.decider_statut(regle, a, dossier, corps.statut, maintenant())
            trancher(c, a, "changement de statut", d, dossier, version=regle["version"])
            c.execute("UPDATE donnees.dossiers SET statut = %s WHERE id = %s", (corps.statut, dossier_id))
        return {"ok": True}

    @app.post("/api/dossiers/{dossier_id}/retrait-consentement")
    def retirer(dossier_id: str, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request), trouver(c, dossier_id)
            exiger_proprietaire(c, a, dossier, "retrait du consentement")
            if regles[dossier["service"]]["base_juridique"]["type"] != "consentement":
                raise Refus(409, "Ce traitement ne repose pas sur le consentement")
            trancher(c, a, "retrait du consentement", moteur.Decision(True, "Accès des agents coupés"), dossier)
            c.execute("UPDATE donnees.dossiers SET consentement = FALSE WHERE id = %s", (dossier_id,))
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
            if a["mineur"]:
                trancher(c, a, "partage", moteur.refus("Personne mineure : le partage revient à un parent"), dossier)
            autre = c.execute("SELECT * FROM coffre.comptes WHERE identifiant = %s AND role = 'usager' AND etat = 'actif'",
                              (corps.identifiant,)).fetchone()
            if autre is None or autre["id"] == a["id"]:
                raise Refus(422, "Indiquez l'identifiant d'un autre usager")
            d = moteur.decider_partage(regle, dossier, corps.champs, corps.jours, t)
            if d.autorise:
                droit = "lecture et correction" if corps.modifier else "lecture"
                d = moteur.Decision(True, f"{d.motif} à {autre['identifiant']} : {droit}", d.champs)
            trancher(c, a, "partage", d, dossier, version=regle["version"], code=422)
            c.execute("""INSERT INTO coffre.partages(dossier_id, proprietaire_id, beneficiaire_id, champs, modifier, expire_le)
                         VALUES(%s, %s, %s, %s, %s, %s) ON CONFLICT (dossier_id, beneficiaire_id) DO UPDATE SET
                         champs = EXCLUDED.champs, modifier = EXCLUDED.modifier, expire_le = EXCLUDED.expire_le""",
                      (dossier_id, a["id"], autre["id"], ",".join(d.champs), corps.modifier, t + corps.jours * 86400))
        return {"ok": True}

    @app.get("/api/partages")
    def lister_partages(request: Request):
        """Ce que j'ai ouvert aux autres, et ce que les autres m'ont ouvert."""
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            lignes = c.execute("""SELECT s.*, d.service, d.statut, p.identifiant AS proprietaire,
                b.identifiant AS beneficiaire FROM coffre.partages s JOIN donnees.dossiers d ON d.id = s.dossier_id
                JOIN coffre.comptes p ON p.id = s.proprietaire_id JOIN coffre.comptes b ON b.id = s.beneficiaire_id
                WHERE (s.proprietaire_id = %s OR s.beneficiaire_id = %s) AND s.expire_le > %s ORDER BY s.id DESC""",
                               (a["id"], a["id"], maintenant())).fetchall()
        r = {"donnes": [], "recus": []}
        for l in lignes:
            r["donnes" if l["proprietaire_id"] == a["id"] else "recus"].append(
                {**{k: l[k] for k in ("id", "dossier_id", "service", "statut", "proprietaire", "beneficiaire", "expire_le",
                                      "modifier")},
                 "champs": l["champs"].split(",")})
        return r

    @app.delete("/api/partages/{partage_id}")
    def retirer_partage(partage_id: int, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            l = c.execute("""SELECT s.dossier_id, b.identifiant FROM coffre.partages s JOIN coffre.comptes b
                             ON b.id = s.beneficiaire_id WHERE s.id = %s AND s.proprietaire_id = %s""",
                          (partage_id, a["id"])).fetchone()
            if l is None:
                raise Refus(404, "Partage introuvable")
            trancher(c, a, "fin de partage", moteur.Decision(True, f"Accès retiré à {l['identifiant']}"),
                     trouver(c, l["dossier_id"]))
            c.execute("DELETE FROM coffre.partages WHERE id = %s", (partage_id,))
        return {"ok": True}

    # --- Signalements : l'usager conteste un accès, le superviseur doit répondre ---

    @app.get("/api/signalements")
    def lister_signalements(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "superviseur", "ssi")
            lignes = c.execute("""SELECT s.*, j.acteur, j.date, j.action, j.decision, j.pseudonyme
                FROM coffre.signalements s JOIN coffre.journal j ON j.id = s.journal_id ORDER BY s.id DESC""").fetchall()
        if a["role"] == "usager":
            p = set(pseudonymes(a))
            return [l for l in lignes if l["pseudonyme"] in p]
        return [l for l in lignes if a["role"] == "ssi" or l["service"] == a["service"]]

    @app.post("/api/signalements", status_code=201)
    def signaler(corps: Signalement, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            l = c.execute("SELECT * FROM coffre.journal WHERE id = %s", (corps.journal_id,)).fetchone()
            if l is None or l["dossier_id"] is None or l["pseudonyme"] not in pseudonymes(a):
                raise Refus(404, "Ligne de journal introuvable")
            if l["role"] == "usager" or corps.motif not in MOTIFS_SIGNALEMENT:
                raise Refus(422, "Signalement non recevable")
            dossier = trouver(c, l["dossier_id"])
            if c.execute("SELECT 1 FROM coffre.signalements WHERE journal_id = %s", (l["id"],)).fetchone():
                raise Refus(409, "Accès déjà signalé")
            trancher(c, a, "signalement", moteur.Decision(True, f"Ligne {l['id']} contestée : {corps.motif}"), dossier)
            c.execute("""INSERT INTO coffre.signalements(journal_id, dossier_id, service, motif, cree_le)
                         VALUES(%s, %s, %s, %s, %s)""", (l["id"], dossier["id"], dossier["service"], corps.motif, maintenant()))
        return {"ok": True}

    @app.post("/api/signalements/{signalement_id}/reponse")
    def repondre(signalement_id: int, corps: Reponse, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            s = c.execute("SELECT * FROM coffre.signalements WHERE id = %s AND service = %s",
                          (signalement_id, a["service"])).fetchone()
            if s is None:
                raise Refus(404, "Signalement introuvable")
            if s["reponse"] or corps.reponse not in REPONSES_SIGNALEMENT:
                raise Refus(409, "Réponse déjà donnée ou non prévue")
            trancher(c, a, "réponse à un signalement", moteur.Decision(True, corps.reponse), trouver(c, s["dossier_id"]))
            c.execute("UPDATE coffre.signalements SET reponse = %s, repondu_le = %s WHERE id = %s",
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
            envois = c.execute("""SELECT envoye_le, protection, empreinte FROM coffre.lots WHERE service = %s
                                  ORDER BY id DESC LIMIT 5""", (a["service"],)).fetchall()
            return {"lot": preparer_lot(c, a["service"]), "protection": soustraitant.protection if soustraitant else None,
                    "envois": envois}

    @app.post("/api/sous-traitance")
    def envoyer(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            if soustraitant is None:
                raise Refus(409, "Aucun sous-traitant configuré")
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
        with base.ouvrir() as c:
            c.execute("INSERT INTO coffre.lots(service, envoye_le, protection, empreinte) VALUES(%s, %s, %s, %s)",
                      (a["service"], maintenant(), soustraitant.protection,
                       hashlib.sha256(json.dumps(lot, sort_keys=True).encode()).hexdigest()))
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
                    return {l["cle"]: l["n"] for l in c.execute(sql, valeurs)}
                if outil == "statistiques":
                    return preparer_lot(c, service)["tableaux"]
                if outil == "activite":
                    return compter("""SELECT 'opérations de ' || action || CASE decision WHEN 'refusé' THEN ' bloquées'
                                      ELSE ' réalisées' END AS cle, count(*) AS n FROM coffre.journal
                                      WHERE service = %s GROUP BY 1""", service)
                if outil == "echeances":
                    return {"dossiers_echus_a_purger": c.execute(
                        "SELECT count(*) AS n FROM donnees.dossiers WHERE service = %s AND expire_le <= %s",
                        (service, t)).fetchone()["n"],
                        "echeance_sous_30_jours": c.execute(
                        "SELECT count(*) AS n FROM donnees.dossiers WHERE service = %s AND expire_le > %s AND expire_le <= %s",
                        (service, t, t + 30 * 86400)).fetchone()["n"]}
                return {"partages_actifs": c.execute(
                    """SELECT count(*) AS n FROM coffre.partages s JOIN donnees.dossiers d ON d.id = s.dossier_id
                       WHERE d.service = %s AND s.expire_le > %s""", (service, t)).fetchone()["n"],
                    "acces_exceptionnels": compter(
                        "SELECT etat AS cle, count(*) AS n FROM coffre.exceptions WHERE service = %s GROUP BY 1", service)}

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

    # --- Accès exceptionnels : demandés par l'agent, accordés par un superviseur ou par la personne concernée ---

    @app.post("/api/exceptions", status_code=201)
    def demander(corps: DemandeException, request: Request):
        with base.ouvrir() as c:
            acteur(c, request, "agent")
        # L'agent IA masque noms et numéros avant l'enregistrement : le journal n'en contient pas.
        masque = ia.pseudonymiser(modele, corps.justification)
        with base.ouvrir() as c:
            a, dossier = acteur(c, request, "agent"), trouver(c, corps.dossier_id)
            regle = regles[dossier["service"]]
            d = moteur.decider_demande_exception(regle, a, dossier, corps.finalite, maintenant())
            if d.autorise and c.execute("""SELECT 1 FROM coffre.exceptions WHERE dossier_id = %s AND agent_id = %s
                                           AND finalite = %s AND etat = 'en attente'""",
                                        (corps.dossier_id, a["id"], corps.finalite)).fetchone():
                raise Refus(409, "Une demande est déjà en attente")
            trancher(c, a, "demande d'accès exceptionnel", d, dossier, corps.finalite, regle["version"])
            c.execute("""INSERT INTO coffre.exceptions(dossier_id, service, agent_id, finalite, justification, demande_le,
                         valideur) VALUES(%s, %s, %s, %s, %s, %s, %s)""",
                      (corps.dossier_id, dossier["service"], a["id"], corps.finalite, masque["texte"], maintenant(),
                       regle["finalites"][corps.finalite]["validation"]))
            if masque["masques"]:
                noter_ia(c, a, "pseudonymisation", masque)
        return {"ok": True, "justification": masque["texte"], "masques": masque["masques"],
                "valideur": regle["finalites"][corps.finalite]["validation"]}

    @app.get("/api/exceptions")
    def lister_exceptions(request: Request):
        """Agent : ses demandes. Superviseur : celles de son service. Usager : celles qui visent ses dossiers."""
        t = maintenant()
        with base.ouvrir() as c:
            a = acteur(c, request, "agent", "superviseur", "usager")
            if a["role"] == "usager":
                lignes = c.execute("""SELECT e.*, p.nom AS agent, d.pseudonyme FROM coffre.exceptions e
                    JOIN coffre.comptes p ON p.id = e.agent_id JOIN donnees.dossiers d ON d.id = e.dossier_id
                    WHERE d.pseudonyme = ANY(%s) ORDER BY e.id DESC LIMIT 50""", (pseudonymes(a),)).fetchall()
            else:
                lignes = c.execute("""SELECT e.*, p.nom AS agent, d.pseudonyme FROM coffre.exceptions e
                    JOIN coffre.comptes p ON p.id = e.agent_id JOIN donnees.dossiers d ON d.id = e.dossier_id
                    WHERE e.service = %s AND (%s = 'superviseur' OR e.agent_id = %s) ORDER BY e.id DESC LIMIT 50""",
                                   (a["service"], a["role"], a["id"])).fetchall()
        for l in lignes:
            f = regles.get(l["service"], {}).get("finalites", {}).get(l["finalite"], {"libelle": l["finalite"], "champs": []})
            l["finalite_libelle"], l["champs"] = f["libelle"], f["champs"]
            l["en_cours"] = l["etat"] == "acceptée" and (l["expire_le"] or 0) > t
            if l["etat"] == "acceptée" and not l["en_cours"]:
                l["etat"] = "expirée"
        return lignes

    @app.post("/api/exceptions/{demande_id}/decision")
    def decider_exception(demande_id: int, corps: DecisionException, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request)
            e = c.execute("SELECT * FROM coffre.exceptions WHERE id = %s FOR UPDATE", (demande_id,)).fetchone()
            if e is None:
                raise Refus(404, "Demande introuvable")
            dossier, regle = trouver(c, e["dossier_id"]), regles[e["service"]]
            if e["valideur"] == "usager":
                d, action = moteur.decider_consentement(proprietaire(a, dossier), e), "consentement à un accès"
                if d.autorise and a.get("mineur"):
                    d = moteur.refus("Personne mineure : un parent répond à sa place (art. 9 (3))")
                if d.autorise and corps.accepter and corps.minutes not in DUREES_CONSENTEMENT:
                    raise Refus(422, "Durée : 5, 15 ou 60 minutes")
                secondes, qui = (corps.minutes or 0) * 60, "la personne concernée"
            else:
                d, action = moteur.decider_validation(a, e), "validation d'accès exceptionnel"
                secondes, qui = duree_exception, "le superviseur"
            if d.autorise and e["etat"] != "en attente":
                raise Refus(409, "Demande déjà traitée")
            if d.autorise:
                champs = tuple(regle["finalites"][e["finalite"]]["champs"])
                d = (moteur.Decision(True, f"Accès ouvert {duree_lisible(secondes)}. Justification : {e['justification']}",
                                     champs)
                     if corps.accepter else moteur.Decision(True, f"Demande refusée par {qui}"))
            trancher(c, a, action, d, dossier, e["finalite"], regle["version"])
            t = maintenant()
            c.execute("UPDATE coffre.exceptions SET etat = %s, expire_le = %s, decide_le = %s WHERE id = %s",
                      ("acceptée", t + secondes, t, demande_id) if corps.accepter else ("rejetée", None, t, demande_id))
        return {"ok": True}

    @app.post("/api/exceptions/{demande_id}/revocation")
    def revoquer(demande_id: int, request: Request):
        """La personne concernée, ou le superviseur du service, referme un accès avant son terme."""
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "superviseur")
            e = c.execute("SELECT * FROM coffre.exceptions WHERE id = %s FOR UPDATE", (demande_id,)).fetchone()
            if e is None:
                raise Refus(404, "Demande introuvable")
            dossier = trouver(c, e["dossier_id"])
            permis = proprietaire(a, dossier) if a["role"] == "usager" else a["service"] == e["service"]
            if not permis:
                trancher(c, a, "révocation d'un accès", moteur.refus("Accès qui ne vous concerne pas"), dossier)
            if e["etat"] != "acceptée" or (e["expire_le"] or 0) <= maintenant():
                raise Refus(409, "Aucun accès en cours à refermer")
            trancher(c, a, "révocation d'un accès", moteur.Decision(True, "Accès refermé avant son terme"),
                     dossier, e["finalite"], regles[e["service"]]["version"])
            c.execute("UPDATE coffre.exceptions SET etat = 'révoquée', expire_le = %s WHERE id = %s",
                      (maintenant(), demande_id))
        return {"ok": True}

    @app.post("/api/purge")
    def purger(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            lignes = c.execute("SELECT * FROM donnees.dossiers WHERE service = %s AND expire_le <= %s",
                               (a["service"], maintenant())).fetchall()
            for dossier in lignes:
                trancher(c, a, "purge", moteur.Decision(True, "Durée de conservation dépassée"), dossier)
                detruire(c, dossier["id"])
        return {"supprimes": len(lignes)}

    @app.get("/api/taches/quotidiennes")
    def taches(request: Request):
        """Appelée chaque nuit par le planificateur de l'hébergeur (en-tête Authorization: Bearer CRON_SECRET)."""
        attendu = config.secret_taches
        recu = request.headers.get("authorization", "")
        if not attendu or not secrets.compare_digest(recu.encode(), f"Bearer {attendu}".encode()):
            raise Refus(401, "Tâche réservée au planificateur")
        with base.ouvrir() as c:
            regulariser(c)
            echus = c.execute("SELECT * FROM donnees.dossiers WHERE expire_le <= %s", (maintenant(),)).fetchall()
            for dossier in echus:
                base.journaliser(c, maintenant(), SYSTEME, "purge", moteur.Decision(
                    True, "Durée de conservation dépassée : données et clés détruites"), dossier)
                detruire(c, dossier["id"])
            c.execute("DELETE FROM coffre.sessions WHERE expire_le <= %s", (maintenant(),))
        return {"purges": len(echus)}

    # --- « Qui a vu mes données ? » ---

    def masquer_usagers(lignes):
        """Pour le personnel, un usager n'a pas de nom : seulement le pseudonyme de son dossier.
        Sinon, l'identifiant de connexion lierait le pseudonyme à la personne."""
        return [{**l, "acteur": "Usager"} if l["role"] == "usager" else l for l in lignes]

    def visibles(c, a):
        lignes, tete = base.lire_journal(c)
        integrite = cles.verifier_journal(lignes, tete)  # sur la chaîne brute, avant tout filtrage
        if a["role"] == "usager":
            p = set(pseudonymes(a))
            depuis = {}  # premier dépôt dans chaque service : les envois suivants concernent aussi l'usager
            for l in lignes:
                if l["pseudonyme"] in p:
                    depuis.setdefault(l["service"], l["id"])
            return [l for l in lignes if l["pseudonyme"] in p
                    or (l["action"] == ENVOI and l["id"] > depuis.get(l["service"], len(lignes)))], integrite
        if a["role"] == "agent":
            return [l for l in lignes if l["role"] == "agent" and l["acteur"] == (a["nom"] or a["identifiant"])], integrite
        if a["role"] == "ssi":
            return masquer_usagers(lignes), integrite
        if a["role"] == "admin":  # l'administration Kaman ne voit que ses propres actes : affiliations, comptes créés
            return [l for l in lignes if l["role"] == "admin"], integrite
        # Le superviseur ne voit pas les consultations des usagers sur leurs propres données.
        return masquer_usagers([l for l in lignes if l["service"] == a["service"]
                                and not (l["role"] == "usager" and l["action"] == "lecture")]), integrite

    @app.get("/api/journal")
    def journal(request: Request):
        """L'usager voit ses lignes, l'agent ses actions, le superviseur son service, la sécurité tout.
        L'intégrité porte toujours sur la chaîne entière."""
        with base.ouvrir() as c:
            a = acteur(c, request)
            lignes, integrite = visibles(c, a)
        return {"integrite": integrite, "total": len(lignes), "entrees": [
            {**{k: v for k, v in l.items() if k != "sceau"},
             "vous": a["role"] == l["role"] == "usager" and l["acteur"] == a["identifiant"]}
            for l in reversed(lignes[-400:])]}

    # --- Sécurité (SSI) : comptes, alertes, intégrité ; jamais le contenu des dossiers ---

    @app.get("/api/ssi/comptes")
    def ssi_comptes(request: Request):
        with base.ouvrir() as c:
            acteur(c, request, "ssi")
            regulariser(c)
            return c.execute("""SELECT id, identifiant, role, service, nom, etat, temporaire_jusqu_au, cree_le,
                                derniere_connexion FROM coffre.comptes ORDER BY
                                CASE role WHEN 'ssi' THEN 0 WHEN 'superviseur' THEN 1 WHEN 'agent' THEN 2 ELSE 3 END,
                                identifiant""").fetchall()

    def compte_cible(c, compte_id, a):
        l = c.execute("SELECT * FROM coffre.comptes WHERE id = %s FOR UPDATE", (compte_id,)).fetchone()
        if l is None:
            raise Refus(404, "Compte introuvable")
        if l["id"] == a["id"]:
            raise Refus(409, "On ne gère pas son propre compte depuis cet écran")
        proteger_demo(l)
        return dict(l)

    @app.post("/api/ssi/comptes/{compte_id}/suspension")
    def ssi_suspendre(compte_id: int, corps: Suspension, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "ssi")
            l = compte_cible(c, compte_id, a)
            if corps.suspendre:
                if l["etat"] == "suspendu":
                    raise Refus(409, "Compte déjà suspendu")
                suspendre(c, l, "décision de l'administrateur sécurité", a)
            else:
                if l["etat"] == "actif":
                    raise Refus(409, "Compte déjà actif")
                if l["temporaire_jusqu_au"] and l["temporaire_jusqu_au"] <= maintenant():
                    raise Refus(409, "Mot de passe temporaire expiré : réinitialisez-le pour réactiver le compte")
                c.execute("UPDATE coffre.comptes SET etat = 'actif' WHERE id = %s", (l["id"],))
                base.journaliser(c, maintenant(), a, "réactivation de compte", moteur.Decision(
                    True, f"Compte {l['identifiant']} réactivé ; les accès précédents ne sont pas rétablis"))
        return {"ok": True}

    @app.post("/api/ssi/comptes/{compte_id}/reinitialisation")
    def ssi_reinitialiser(compte_id: int, request: Request):
        """Mot de passe temporaire, montré une seule fois, valable 24 h ; le compte est réactivé."""
        temporaire = "-".join(secrets.token_hex(3) for _ in range(4))
        with base.ouvrir() as c:
            a = acteur(c, request, "ssi")
            l = compte_cible(c, compte_id, a)
            jusqu_au = maintenant() + DUREE_TEMPORAIRE
            c.execute("""UPDATE coffre.comptes SET empreinte = %s, temporaire_jusqu_au = %s, etat = 'actif'
                         WHERE id = %s""", (hacher(temporaire), jusqu_au, l["id"]))
            c.execute("DELETE FROM coffre.sessions WHERE compte_id = %s", (l["id"],))
            base.journaliser(c, maintenant(), a, "réinitialisation du mot de passe", moteur.Decision(
                True, f"Compte {l['identifiant']} : mot de passe temporaire valable 24 h, sessions fermées"))
        return {"identifiant": l["identifiant"], "mot_de_passe": temporaire, "jusqu_au": jusqu_au}

    @app.get("/api/ssi/apercu")
    def ssi_apercu(request: Request):
        t = maintenant()
        with base.ouvrir() as c:
            acteur(c, request, "ssi")
            regulariser(c)
            lignes, tete = base.lire_journal(c)
            comptes = c.execute("""SELECT role, etat, count(*) AS n FROM coffre.comptes GROUP BY role, etat""").fetchall()
            signalements = c.execute("""SELECT count(*) FILTER (WHERE reponse IS NULL) AS ouverts, count(*) AS total
                                        FROM coffre.signalements""").fetchone()
            temporaires = c.execute("""SELECT count(*) AS n FROM coffre.comptes WHERE temporaire_jusqu_au IS NOT NULL
                                       AND etat = 'actif'""").fetchone()["n"]
        refus = [l for l in lignes if l["decision"] == "refusé"]
        return {"integrite": cles.verifier_journal(lignes, tete), "comptes": comptes, "signalements": signalements,
                "temporaires": temporaires, "refus_7_jours": sum(1 for l in refus if l["date"] > t - 7 * 86400),
                "alertes": [{k: v for k, v in l.items() if k != "sceau"} for l in masquer_usagers(refus[-30:])[::-1]]}

    # --- Autorité parentale : rattachement et accord sur les dossiers d'un mineur (art. 9 (3), art. 40 (3)) ---

    @app.get("/api/tutelle")
    def tutelle(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            enfants = c.execute("""SELECT id, identifiant, tutelle, cree_le FROM coffre.comptes WHERE tuteur_id = %s
                                   AND tutelle IN ('en attente', 'acceptée') ORDER BY identifiant""", (a["id"],)).fetchall()
            parent = c.execute("SELECT identifiant FROM coffre.comptes WHERE id = %s", (a["tuteur_id"],)).fetchone() \
                if a["tuteur_id"] else None
            for e in enfants:
                p = [cles.pseudonyme(s, e["id"]) for s in regles]
                e["dossiers"] = c.execute("""SELECT id, service, statut, cree_le, accord_parental FROM donnees.dossiers
                                             WHERE pseudonyme = ANY(%s) ORDER BY cree_le DESC""", (p,)).fetchall() \
                    if e["tutelle"] == "acceptée" else []
        return {"mineur": a["mineur"], "parent": parent["identifiant"] if parent else None, "etat": a["tutelle"],
                "enfants": enfants}

    @app.post("/api/tutelle/{enfant_id}/decision")
    def decider_tutelle(enfant_id: int, corps: Accord, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            e = c.execute("SELECT * FROM coffre.comptes WHERE id = %s AND tuteur_id = %s", (enfant_id, a["id"])).fetchone()
            if e is None:
                raise Refus(404, "Aucune demande de rattachement")
            etat = "acceptée" if corps.accepter else "refusée"
            c.execute("UPDATE coffre.comptes SET tutelle = %s, tuteur_id = %s WHERE id = %s",
                      (etat, a["id"] if corps.accepter else None, enfant_id))
            base.journaliser(c, maintenant(), a, "rattachement parental", moteur.Decision(
                corps.accepter, f"{e['identifiant']} : rattachement {etat} par un parent"))
        return {"ok": True}

    @app.post("/api/dossiers/{dossier_id}/accord-parental")
    def accord_parental(dossier_id: str, corps: Accord, request: Request):
        with base.ouvrir() as c:
            a, dossier = acteur(c, request, "usager"), trouver(c, dossier_id)
            if not dossier_d_enfant(a, dossier):
                trancher(c, a, "accord parental", moteur.refus("Seul un parent rattaché peut répondre"), dossier)
            d = moteur.Decision(True, "Accord du parent : le traitement peut commencer" if corps.accepter
                                else "Refus du parent : aucun agent n'ouvrira ce dossier (art. 40 (3))")
            trancher(c, a, "accord parental", d, dossier, version=dossier["regle_version"])
            c.execute("UPDATE donnees.dossiers SET accord_parental = %s WHERE id = %s",
                      ("accordé" if corps.accepter else "refusé", dossier_id))
        return {"ok": True}

    # --- Formulaires : chaque structure publie le sien, versionné, sous contrôle de minimisation ---

    @app.get("/api/formulaire")
    def formulaire(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            historique = c.execute("""SELECT version, publie_le, publie_par FROM donnees.formulaires WHERE service = %s
                                      ORDER BY id DESC LIMIT 20""", (a["service"],)).fetchall()
            dossiers = c.execute("SELECT regle_version AS version, count(*) AS n FROM donnees.dossiers WHERE service = %s "
                                 "GROUP BY 1", (a["service"],)).fetchall()
        return {"actuel": regles[a["service"]], "historique": historique, "dossiers_par_version": dossiers}

    @app.post("/api/formulaire")
    def publier(corps: Publication, request: Request):
        if len(json.dumps(corps.regle)) > 60_000:
            raise Refus(413, "Formulaire trop volumineux")
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            ancien = regles[a["service"]]
            nouveau = {**json.loads(json.dumps(corps.regle)), "service": a["service"],
                       "version": version_suivante(ancien["version"])}
            try:
                moteur.valider_regle(nouveau, "formulaire")
            except moteur.RegleInvalide as e:
                trancher(c, a, "publication du formulaire", moteur.refus(str(e).split(" : ", 1)[-1]), code=422)
            ajoutes, retires = nouveau["champs"].keys() - ancien["champs"].keys(), ancien["champs"].keys() - nouveau["champs"].keys()
            ecart = "; ".join(x for x in (f"ajout : {', '.join(sorted(ajoutes))}" if ajoutes else "",
                                          f"retrait : {', '.join(sorted(retires))}" if retires else "") if x) or "ajustements"
            base.journaliser(c, maintenant(), a, "publication du formulaire", moteur.Decision(
                True, f"Version {nouveau['version']} ({ecart}). Les dossiers déjà déposés gardent leur version.",
                tuple(sorted(nouveau["champs"]))), version=nouveau["version"])
            c.execute("""INSERT INTO donnees.formulaires(service, version, regle, publie_le, publie_par)
                         VALUES(%s, %s, %s, %s, %s)""", (a["service"], nouveau["version"], Json(nouveau), maintenant(),
                                                        a["nom"] or a["identifiant"]))
            actualiser_regles(c)
        return {"version": nouveau["version"], "regle": regles[a["service"]]}

    def creer_compte(c, identifiant, role, service, nom):
        temporaire = "-".join(secrets.token_hex(3) for _ in range(4))
        try:
            c.execute("""INSERT INTO coffre.comptes(identifiant, empreinte, role, service, nom, cree_le, temporaire_jusqu_au)
                         VALUES(%s, %s, %s, %s, %s, %s, %s)""",
                      (identifiant, hacher(temporaire), role, service, nom, maintenant(), maintenant() + DUREE_TEMPORAIRE))
        except psycopg.errors.UniqueViolation:
            raise Refus(409, f"Identifiant déjà pris : {identifiant}") from None
        return {"identifiant": identifiant, "mot_de_passe": temporaire, "jusqu_au": maintenant() + DUREE_TEMPORAIRE}

    @app.get("/api/equipe")
    def equipe(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            return c.execute("""SELECT p.id, p.identifiant, p.nom, p.role, p.etat, p.derniere_connexion,
                                count(d.id) FILTER (WHERE d.statut = %s) AS en_attente, count(d.id) AS dossiers
                                FROM coffre.comptes p LEFT JOIN donnees.dossiers d ON d.agent_id = p.id
                                WHERE p.service = %s AND p.role IN ('agent', 'superviseur') GROUP BY p.id ORDER BY p.role, p.identifiant""",
                             (regles[a["service"]]["statuts"][0], a["service"])).fetchall()

    @app.post("/api/equipe", status_code=201)
    def ajouter_agent(corps: NouvelAgent, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur")
            compte = creer_compte(c, corps.identifiant, "agent", a["service"], corps.nom)
            base.journaliser(c, maintenant(), a, "création de compte", moteur.Decision(
                True, f"Agent {corps.identifiant} : mot de passe temporaire valable 24 h"))
        return compte

    # --- Administration Kaman : les structures affiliées ---

    @app.get("/api/admin/structures")
    def structures(request: Request):
        with base.ouvrir() as c:
            acteur(c, request, "admin")
            comptes = {l["service"]: l for l in c.execute("""SELECT service, count(*) FILTER (WHERE role = 'agent') AS agents,
                string_agg(identifiant, ', ') FILTER (WHERE role = 'superviseur') AS superviseurs
                FROM coffre.comptes WHERE service IS NOT NULL GROUP BY service""")}
            dossiers = {l["service"]: l["n"] for l in c.execute("SELECT service, count(*) AS n FROM donnees.dossiers GROUP BY 1")}
            versions = {l["service"]: l["n"] for l in c.execute("SELECT service, count(*) AS n FROM donnees.formulaires GROUP BY 1")}
            susp = {l["service"]: l for l in c.execute("SELECT * FROM coffre.structures")}
        return [{"service": s, "libelle": r["libelle"], "responsable": r["responsable"], "categorie": r.get("categorie", ""),
                 "description": r.get("description", ""), "version": r["version"], "versions": versions.get(s, 0),
                 "champs": len(r["champs"]), "base_juridique": r["base_juridique"]["libelle"], "dossiers": dossiers.get(s, 0),
                 "agents": comptes.get(s, {}).get("agents", 0), "superviseurs": comptes.get(s, {}).get("superviseurs"),
                 "suspension": {"motif": susp[s]["motif"], "depuis": susp[s]["depuis"], "par": susp[s]["par"]} if s in susp else None}
                for s, r in sorted(regles.items())]

    @app.get("/api/admin/structures/{service}")
    def fiche_structure(service: str, request: Request):
        """Tout ce qui décrit une structure, sans aucune donnée personnelle : des comptes, des versions, des compteurs."""
        if service not in regles:
            raise Refus(404, "Structure inconnue")
        t, r = maintenant(), regles[service]
        with base.ouvrir() as c:
            acteur(c, request, "admin")
            versions = c.execute("""SELECT version, publie_le, publie_par FROM donnees.formulaires WHERE service = %s
                                    ORDER BY id DESC""", (service,)).fetchall()
            equipe = c.execute("""SELECT identifiant, nom, role, etat, derniere_connexion FROM coffre.comptes
                                  WHERE service = %s AND role IN ('agent', 'superviseur') ORDER BY role DESC, identifiant""",
                               (service,)).fetchall()
            statuts = {l["statut"]: l["n"] for l in c.execute(
                "SELECT statut, count(*) AS n FROM donnees.dossiers WHERE service = %s GROUP BY 1", (service,))}
            requetes = c.execute("""SELECT count(*) FILTER (WHERE etat = 'ouverte') AS ouvertes,
                                    count(*) FILTER (WHERE etat = 'ouverte' AND echeance < %s) AS en_retard,
                                    count(*) FILTER (WHERE etat <> 'ouverte') AS traitees FROM coffre.requetes WHERE service = %s""",
                                 (t, service)).fetchone()
            signalements = c.execute("""SELECT count(*) FILTER (WHERE reponse IS NULL) AS ouverts, count(*) AS total
                                        FROM coffre.signalements WHERE service = %s""", (service,)).fetchone()
            activite = c.execute("""SELECT count(*) FILTER (WHERE date > %s) AS actes_7_jours,
                                    count(*) FILTER (WHERE date > %s AND decision = 'refusé') AS refus_7_jours, max(date) AS dernier
                                    FROM coffre.journal WHERE service = %s""", (t - 7 * 86400, t - 7 * 86400, service)).fetchone()
            lots = c.execute("""SELECT envoye_le, protection FROM coffre.lots WHERE service = %s ORDER BY id DESC LIMIT 5""",
                             (service,)).fetchall()
            s = suspendue(c, service)
        return {"service": service, "libelle": r["libelle"], "responsable": r["responsable"], "categorie": r.get("categorie", ""),
                "description": r.get("description", ""), "version": r["version"], "base_juridique": r["base_juridique"]["libelle"],
                "finalites": [{"id": k, "libelle": f["libelle"], "champs": len(f["champs"]), "exceptionnel": f.get("exceptionnel", False)}
                              for k, f in r["finalites"].items()],
                "champs": len(r["champs"]), "sensibles": sum(1 for v in r["champs"].values() if v.get("sensibilite") == "elevee"),
                "conservation_jours": r.get("conservation_jours"), "sous_traitance": r.get("sous_traitance", {}).get("champs", []),
                "versions": versions, "equipe": equipe, "statuts": [{"statut": k, "n": statuts.get(k, 0)} for k in r["statuts"]],
                "requetes": requetes, "signalements": signalements, "activite": activite, "lots": lots,
                "suspension": {"motif": s["motif"], "depuis": s["depuis"], "par": s["par"]} if s else None}

    @app.post("/api/admin/structures/{service}/suspension")
    def suspendre_structure(service: str, corps: SuspensionStructure, request: Request):
        if service not in regles:
            raise Refus(404, "Structure inconnue")
        with base.ouvrir() as c:
            a = acteur(c, request, "admin")
            deja = suspendue(c, service)
            if corps.suspendre:
                if deja:
                    raise Refus(409, "Structure déjà suspendue")
                motif = corps.motif.strip()
                if len(motif) < 5:
                    raise Refus(422, "Indiquez le motif de la suspension")
                c.execute("INSERT INTO coffre.structures(service, motif, depuis, par) VALUES(%s, %s, %s, %s)",
                          (service, motif, maintenant(), a["nom"] or a["identifiant"]))
                # Les sessions du personnel sont fermées : plus aucune lecture à partir de maintenant.
                c.execute("""DELETE FROM coffre.sessions WHERE compte_id IN (SELECT id FROM coffre.comptes
                             WHERE service = %s AND role IN ('agent', 'superviseur'))""", (service,))
                decision = moteur.Decision(True, f"{regles[service]['libelle']} : {motif}. Dépôts et traitements arrêtés, droits des usagers maintenus")
            else:
                if not deja:
                    raise Refus(409, "Structure non suspendue")
                c.execute("DELETE FROM coffre.structures WHERE service = %s", (service,))
                decision = moteur.Decision(True, f"{regles[service]['libelle']} : reprise des dépôts et des traitements")
            base.journaliser(c, maintenant(), {**a, "service": service},
                             "suspension d'une structure" if corps.suspendre else "réactivation d'une structure", decision)
        return {"ok": True}

    @app.get("/api/admin/sante")
    def sante(request: Request):
        """État de la plateforme : chaîne du journal, comptes, files d'attente, derniers lots. Aucune donnée personnelle."""
        t = maintenant()
        with base.ouvrir() as c:
            acteur(c, request, "admin")
            lignes, tete = base.lire_journal(c)
            comptes = c.execute("SELECT role, etat, count(*) AS n FROM coffre.comptes GROUP BY role, etat ORDER BY role, etat").fetchall()
            dossiers = c.execute("SELECT count(*) AS n FROM donnees.dossiers").fetchone()["n"]
            requetes = c.execute("""SELECT count(*) FILTER (WHERE etat = 'ouverte') AS ouvertes,
                                    count(*) FILTER (WHERE etat = 'ouverte' AND echeance < %s) AS en_retard FROM coffre.requetes""",
                                 (t,)).fetchone()
            signalements = c.execute("SELECT count(*) FILTER (WHERE reponse IS NULL) AS ouverts FROM coffre.signalements").fetchone()
            mineurs = c.execute("""SELECT count(*) FILTER (WHERE accord_parental = 'en attente') AS en_attente
                                   FROM donnees.dossiers""").fetchone()
            lots = c.execute("SELECT service, envoye_le, protection FROM coffre.lots ORDER BY id DESC LIMIT 5").fetchall()
            nb_susp = c.execute("SELECT count(*) AS n FROM coffre.structures").fetchone()["n"]
        jour = [l for l in lignes if l["date"] > t - 86400]
        return {"integrite": cles.verifier_journal(lignes, tete), "journal": len(lignes), "actes_24_h": len(jour),
                "refus_24_h": sum(1 for l in jour if l["decision"] == "refusé"), "comptes": comptes, "dossiers": dossiers,
                "structures": len(regles), "suspendues": nb_susp, "requetes": requetes, "signalements": signalements,
                "accords_parentaux_en_attente": mineurs["en_attente"], "lots": lots,
                "soustraitant": soustraitant.protection if soustraitant else None, "ia": modele.disponible(),
                "hebergement": config.hebergement, "version": VERSION}

    @app.post("/api/admin/structures", status_code=201)
    def nouvelle_structure(corps: NouvelleStructure, request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "admin")
            if corps.service in regles:
                raise Refus(409, "Cette structure existe déjà")
            regle = moteur.valider_regle(modele_formulaire(corps), corps.service)
            c.execute("""INSERT INTO donnees.formulaires(service, version, regle, publie_le, publie_par)
                         VALUES(%s, %s, %s, %s, %s)""", (corps.service, "1.0", Json(regle), maintenant(), a["nom"] or a["identifiant"]))
            compte = creer_compte(c, corps.superviseur, "superviseur", corps.service, corps.nom_superviseur)
            base.journaliser(c, maintenant(), {**a, "service": corps.service}, "affiliation d'une structure", moteur.Decision(
                True, f"{corps.libelle} : formulaire 1.0, superviseur {corps.superviseur}"))
            actualiser_regles(c)
        return {"service": corps.service, "superviseur": compte}

    # --- Exercice des droits : demandes formelles adressées au responsable du traitement ---

    @app.get("/api/requetes")
    def requetes(request: Request):
        with base.ouvrir() as c:
            a = acteur(c, request, "usager", "superviseur", malgre_suspension=True)
            if a["role"] == "usager":
                return c.execute("SELECT * FROM coffre.requetes WHERE compte_id = %s ORDER BY id DESC", (a["id"],)).fetchall()
            lignes = c.execute("SELECT * FROM coffre.requetes WHERE service = %s ORDER BY etat = 'ouverte' DESC, id DESC",
                               (a["service"],)).fetchall()
        return [{k: v for k, v in l.items() if k != "compte_id"} for l in lignes]  # le superviseur ne voit qu'un pseudonyme

    @app.post("/api/requetes", status_code=201)
    def nouvelle_requete(corps: Requete, request: Request):
        if corps.type not in TYPES_REQUETE:
            raise Refus(422, "Type de demande inconnu")
        with base.ouvrir() as c:
            a = acteur(c, request, "usager")
            if corps.service not in regles:
                raise Refus(404, "Structure inconnue")
            t, cible = maintenant(), {"id": None, "service": corps.service, "pseudonyme": cles.pseudonyme(corps.service, a["id"])}
            base.journaliser(c, t, a, "demande d'exercice d'un droit", moteur.Decision(
                True, f"{TYPES_REQUETE[corps.type]} : réponse attendue sous {DELAI_REQUETE // 86400} jours"), cible)
            r = c.execute("""INSERT INTO coffre.requetes(compte_id, service, pseudonyme, type, precision, cree_le, echeance)
                             VALUES(%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                          (a["id"], corps.service, cible["pseudonyme"], corps.type, corps.precision.strip(), t, t + DELAI_REQUETE)).fetchone()
        return {"id": r["id"]}

    @app.post("/api/requetes/{requete_id}/reponse")
    def repondre_requete(requete_id: int, corps: ReponseRequete, request: Request):
        if corps.etat not in ("traitée", "refusée"):
            raise Refus(422, "État : traitée ou refusée")
        with base.ouvrir() as c:
            a = acteur(c, request, "superviseur", malgre_suspension=True)  # suspendue, la structure répond encore aux droits
            q = c.execute("SELECT * FROM coffre.requetes WHERE id = %s AND service = %s FOR UPDATE", (requete_id, a["service"])).fetchone()
            if q is None:
                raise Refus(404, "Demande introuvable")
            if q["etat"] != "ouverte":
                raise Refus(409, "Demande déjà traitée")
            base.journaliser(c, maintenant(), a, "réponse à une demande de droit", moteur.Decision(
                True, f"{TYPES_REQUETE[q['type']]} : {corps.etat}"), {"id": None, "service": q["service"], "pseudonyme": q["pseudonyme"]})
            c.execute("UPDATE coffre.requetes SET etat = %s, reponse = %s, repondu_le = %s WHERE id = %s",
                      (corps.etat, corps.reponse.strip(), maintenant(), requete_id))
        return {"ok": True}

    # --- Attaques simulées et remise à zéro (mode démonstration uniquement) ---

    if demo:
        @app.post("/api/demo/vol-base")
        def voler(corps: Recherche, request: Request):
            """Ce qu'obtient un voleur de la base : toutes les tables copiées telles quelles, puis fouillées."""
            with base.ouvrir() as c:
                acteur(c, request)
                copie = {t: c.execute(f"SELECT * FROM {t}").fetchall() for t in TABLES_VOLEES}
                echantillon = c.execute("""SELECT d.pseudonyme, v.champ, v.chiffre FROM donnees.valeurs v
                    JOIN donnees.dossiers d ON d.id = v.dossier_id ORDER BY d.cree_le DESC LIMIT 6""").fetchall()
            texte = json.dumps(copie, ensure_ascii=False, default=str)
            mot = corps.recherche.strip()
            return {"octets": len(texte.encode()), "tables": len(copie), "lignes_copiees": sum(map(len, copie.values())),
                    "occurrences": texte.lower().count(mot.lower()) if mot else None, "lignes": echantillon}

        @app.post("/api/demo/dossier-d-un-autre")
        def dossier_d_un_autre(request: Request):
            """Suppose que l'agent a obtenu l'identifiant d'un dossier qui ne lui est pas affecté."""
            with base.ouvrir() as c:
                a = acteur(c, request, "agent")
                l = c.execute("""SELECT id, pseudonyme FROM donnees.dossiers WHERE agent_id != %s AND service = %s
                                 ORDER BY cree_le DESC LIMIT 1""", (a["id"], a["service"])).fetchone()
            if l is None:
                raise Refus(409, "Aucun dossier d'un autre agent")
            return l

        @app.post("/api/demo/falsifier-journal")
        def falsifier(request: Request):
            """Un administrateur malveillant maquille un refus, sur une copie en mémoire."""
            with base.ouvrir() as c:
                acteur(c, request)
                lignes, tete = base.lire_journal(c)
            avant = cles.verifier_journal(lignes, tete)
            cible = next((l for l in reversed(lignes) if l["decision"] == "refusé"), lignes[-1] if lignes else None)
            if cible is None:
                raise Refus(409, "Le journal est vide : déposez d'abord une demande")
            original = {k: masquer_usagers([cible])[0][k] for k in ("id", "acteur", "decision", "action", "date")}
            cible["acteur"], cible["decision"] = "Personne", "autorisé"
            return {"avant": avant, "original": original, "apres": cles.verifier_journal(lignes, tete)}

        @app.get("/api/demo/soustraitant")
        def chez_le_soustraitant(request: Request):
            """Ce que le sous-traitant a reçu et conservé : tout ce qu'il saura jamais."""
            with base.ouvrir() as c:
                acteur(c, request)
            stock = config.lots_soustraitant
            return {"lots": stock.derniers(5) if stock else [], "protection": soustraitant.protection if soustraitant else None}

        @app.post("/api/demo/reinitialiser")
        def reinitialiser(request: Request):
            with base.ouvrir() as c:
                a = acteur(c, request, "ssi")
                base.journaliser(c, maintenant(), a, "remise à zéro", moteur.Decision(True, "Démonstration réinitialisée"))
            base.vider()
            garnir(app, maintenant(), volume=True)
            return {"ok": True}

    if config.interface:
        app.mount("/", InterfaceStatique(directory=config.interface, html=True))
    return app


class InterfaceStatique(StaticFiles):
    """Fichiers de l'interface ; toute autre adresse (lien profond de l'application) renvoie index.html."""

    async def get_response(self, chemin: str, scope):
        try:
            return await super().get_response(chemin, scope)
        except Exception as e:
            if getattr(e, "status_code", None) == 404 and not chemin.startswith("api/") and "." not in chemin.rsplit("/", 1)[-1]:
                return await super().get_response("index.html", scope)
            raise
