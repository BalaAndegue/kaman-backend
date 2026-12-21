"""Canal Kaman : la couche de protection ajoutée quand le réseau est en HTTP.

1. Certificats : le serveur présente celui que la CA lui a délivré ; entre serveurs, les deux le font.
2. Asymétrique : échange de clés éphémères ECDH P-256, signé avec la clé du certificat (RSA-PSS).
3. Symétrique : tout le reste est chiffré en AES-256-GCM, avec une clé par sens et un numéro par message.

Le chemin, la méthode, le corps, le statut et la session sont à l'intérieur du chiffré.
Sur HTTPS, TLS joue déjà ce rôle : le canal laisse passer.
"""
import asyncio
import base64
import hashlib
import json
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import enveloppe
from .ca import CertificatRefuse, Identite, nom_commun, verifier_certificat
from .coffre import b64

VERSION = "kaman-canal-v1"
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
DUREE, CANAUX_MAX, TAILLE_MAX, FENETRE = 3600, 1000, 256 * 1024, 64
DERIVE_HORLOGE = 300


class CanalRefuse(Exception):
    pass


def _empreinte(bonjour: str, reponse: str = "") -> bytes:
    return hashlib.sha256(bonjour.encode() + b"\x00" + reponse.encode()).digest()


def _cles(secret: bytes, empreinte: bytes):
    brut = HKDF(hashes.SHA256(), 64, empreinte, VERSION.encode()).derive(secret)
    return AESGCM(brut[:32]), AESGCM(brut[32:])


def _spki(cle) -> str:
    return b64(cle.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo))


def _cle_ephemere(texte: str):
    cle = serialization.load_der_public_key(base64.b64decode(texte, validate=True))
    if not isinstance(cle, ec.EllipticCurvePublicKey) or not isinstance(cle.curve, ec.SECP256R1):
        raise CanalRefuse("clé éphémère refusée")
    return cle


def _signer(identite: Identite, role: str, empreinte: bytes) -> str:
    return b64(identite.cle.sign(f"{VERSION} {role}\x00".encode() + empreinte, PSS, hashes.SHA256()))


def _verifier_signature(cert, role: str, empreinte: bytes, signature: str):
    try:
        cert.public_key().verify(base64.b64decode(signature), f"{VERSION} {role}\x00".encode() + empreinte,
                                 PSS, hashes.SHA256())
    except InvalidSignature:
        raise CanalRefuse("signature de l'échange invalide") from None


def _iv(n: int) -> bytes:
    return n.to_bytes(12, "big")


def _aad(canal: str, n: int, sens: str) -> bytes:
    return f"{canal}|{n}|{sens}".encode()


class _Session:
    def __init__(self, recevoir, envoyer, pair):
        self.recevoir, self.envoyer, self.pair = recevoir, envoyer, pair
        self.fin, self.cookie = time.monotonic() + DUREE, ""
        self.plus_haut, self.vus = 0, set()

    def accepter(self, n: int):
        """Anti-rejeu : chaque numéro sert une fois, dans une fenêtre qui tolère les requêtes simultanées."""
        if n <= self.plus_haut - FENETRE or n in self.vus:
            raise CanalRefuse("message rejoué")
        self.vus.add(n)
        self.plus_haut = max(self.plus_haut, n)
        self.vus = {v for v in self.vus if v > self.plus_haut - FENETRE}


class CanalServeur:
    """Enveloppe ASGI. En HTTP, rien n'atteint l'application sans passer par le canal."""

    def __init__(self, app, identite: Identite, pairs_autorises=None):
        self.app, self.identite, self.pairs = app, identite, pairs_autorises
        self.sessions: dict[str, _Session] = {}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["scheme"] == "https":
            return await self.app(scope, receive, send)
        chemin = scope["path"]
        if scope["method"] != "POST" or not (chemin == "/canal" or chemin.startswith("/canal/")):
            return await _repondre(send, 403, {"erreur": "HTTP non protégé refusé : passez par l'application cliente"})
        try:
            corps = json.loads(await _lire(receive))
            if chemin == "/canal":
                return await _repondre(send, 200, self.ouvrir(corps))
            return await _repondre(send, 200, await self.relayer(chemin.removeprefix("/canal/"), corps, scope))
        except (CanalRefuse, CertificatRefuse) as e:
            await _repondre(send, 400, {"erreur": f"Canal refusé : {e}"})
        except (ValueError, KeyError, TypeError, InvalidTag, OverflowError):
            await _repondre(send, 400, {"erreur": "Canal refusé : message illisible"})

    def ouvrir(self, corps) -> dict:
        texte = corps["bonjour"]
        bonjour = json.loads(texte)
        if bonjour["v"] != VERSION or bonjour["serveur"] != self.identite.nom:
            raise CanalRefuse("version ou destinataire inattendu")
        pair = None
        if self.pairs is not None:  # échange entre serveurs : le client s'identifie aussi
            if "cert" not in bonjour:
                raise CanalRefuse("certificat client exigé")
            if abs(time.time() - bonjour["date"]) > DERIVE_HORLOGE:
                raise CanalRefuse("demande trop ancienne")
            cert = x509.load_der_x509_certificate(base64.b64decode(bonjour["cert"], validate=True))
            verifier_certificat(cert, self.identite.racine)
            _verifier_signature(cert, "client", _empreinte(texte), corps["signature"])
            pair = nom_commun(cert)
            if pair not in self.pairs:
                raise CanalRefuse("serveur non autorisé")
        distante = _cle_ephemere(bonjour["ephemere"])
        t = time.monotonic()
        self.sessions = {k: s for k, s in self.sessions.items() if s.fin > t}
        if len(self.sessions) >= CANAUX_MAX:
            raise CanalRefuse("trop de canaux ouverts")
        cle, canal = ec.generate_private_key(ec.SECP256R1()), secrets.token_urlsafe(18)
        reponse = json.dumps({"canal": canal, "ephemere": _spki(cle), "alea": secrets.token_hex(16),
                              "cert": b64(self.identite.der)})
        empreinte = _empreinte(texte, reponse)
        montant, descendant = _cles(cle.exchange(ec.ECDH(), distante), empreinte)
        self.sessions[canal] = _Session(montant, descendant, pair)
        return {"reponse": reponse, "signature": _signer(self.identite, "serveur", empreinte)}

    async def relayer(self, canal: str, corps: dict, scope) -> dict:
        s = self.sessions.get(canal)
        if s is None or s.fin <= time.monotonic():
            raise CanalRefuse("canal inconnu ou expiré")
        n = corps["n"]
        if type(n) is not int or n < 1:
            raise CanalRefuse("numéro invalide")
        clair = s.recevoir.decrypt(_iv(n), base64.b64decode(corps["d"], validate=True), _aad(canal, n, "montant"))
        s.accepter(n)  # après l'authentification : un faux message ne consomme pas de numéro
        statut, contenu = await self._appeler(s, json.loads(clair), scope)
        reponse = json.dumps({"statut": statut, "corps": contenu}).encode()
        return {"d": b64(s.envoyer.encrypt(_iv(n), reponse, _aad(canal, n, "descendant")))}

    async def _appeler(self, s: _Session, demande: dict, scope):
        """Rejoue la requête déchiffrée dans l'application, sans nouveau passage par le réseau."""
        chemin = demande["chemin"]
        corps = b"" if demande.get("corps") is None else json.dumps(demande["corps"]).encode()
        entetes = [(b"host", b"canal"), (b"content-type", b"application/json"),
                   (b"content-length", str(len(corps)).encode())]
        if s.cookie:
            entetes.append((b"cookie", f"session={s.cookie}".encode()))
        interne = {"type": "http", "asgi": scope.get("asgi", {"version": "3.0"}), "http_version": "1.1", "scheme": "https",
                   "method": demande["methode"], "path": chemin, "raw_path": chemin.encode(), "root_path": "",
                   "query_string": b"", "headers": entetes, "client": scope.get("client"),
                   "server": scope.get("server"), "pair": s.pair}
        recu, morceaux, statut, fini = False, [], 500, asyncio.Event()

        async def receive():
            nonlocal recu
            if recu:  # ne signaler la déconnexion qu'à la fin, sinon la réponse est abandonnée
                await fini.wait()
                return {"type": "http.disconnect"}
            recu = True
            return {"type": "http.request", "body": corps, "more_body": False}

        async def send(message):
            nonlocal statut
            if message["type"] == "http.response.start":
                statut = message["status"]
                for cle, valeur in message["headers"]:
                    if cle.lower() == b"set-cookie":  # la session reste côté serveur, liée au canal
                        c = SimpleCookie(valeur.decode()).get("session")
                        s.cookie = c.value if c else s.cookie
            elif message["type"] == "http.response.body":
                morceaux.append(message.get("body", b""))
                if not message.get("more_body"):
                    fini.set()

        await self.app(interne, receive, send)
        try:
            return statut, json.loads(b"".join(morceaux) or b"null")
        except ValueError:
            return statut, {"erreur": "Réponse non transmissible"}


async def _lire(receive) -> bytes:
    corps = b""
    while True:
        m = await receive()
        corps += m.get("body", b"")
        if len(corps) > TAILLE_MAX:
            raise CanalRefuse("message trop grand")
        if not m.get("more_body"):
            return corps


async def _repondre(send, statut, contenu):
    corps = json.dumps(contenu).encode()
    await send({"type": "http.response.start", "status": statut, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(corps)).encode()),
        (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]})
    await send({"type": "http.response.body", "body": corps})


class ClientServeur:
    """Appels d'un serveur à un autre, selon l'adresse et l'hébergement :
    - https : TLS mutuel (chaque serveur présente son certificat) ;
    - http : canal Kaman ;
    - mode enveloppe (hébergeur qui termine TLS, comme Vercel) : HTTPS + message signé et chiffré de bout en bout.
    """

    def __init__(self, url: str, identite: Identite, nom_attendu: str, poster=None, mode: str | None = None):
        self.url, self.identite, self.attendu = url.rstrip("/"), identite, nom_attendu
        https = urlsplit(self.url).scheme == "https"
        self.mode = mode or ("tls" if https else "canal")
        if self.mode not in ("tls", "canal", "enveloppe"):
            raise ValueError("mode inconnu")
        self.tls = self.mode == "tls"
        self.trames = []  # dernier échange tel qu'il circule, pour la démonstration
        self._verrou, self._canal, self._cert = threading.Lock(), None, None
        self._poster = poster or self._http
        self._contexte = None
        if self.mode == "tls":
            self._contexte = ssl.create_default_context(cafile=str(identite.chemin_racine))
            self._contexte.load_cert_chain(identite.chemin_cert, identite.chemin_cle)
        elif https:
            self._contexte = ssl.create_default_context()  # certificat public de l'hébergeur

    @property
    def protection(self) -> str:
        return {"tls": "HTTPS (TLS mutuel)",
                "canal": "HTTP + canal Kaman (certificats, ECDH, AES-256-GCM)",
                "enveloppe": "HTTPS + enveloppe Kaman (signée RSA-PSS, chiffrée AES-256-GCM pour le seul destinataire)"
                }[self.mode]

    def _http(self, chemin: str, corps: dict | None):
        requete = urllib.request.Request(self.url + chemin, None if corps is None else json.dumps(corps).encode(),
                                         {"Content-Type": "application/json"}, method="GET" if corps is None else "POST")
        try:
            with urllib.request.urlopen(requete, timeout=10, context=self._contexte) as r:
                return r.status, json.loads(r.read(TAILLE_MAX))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read(TAILLE_MAX) or b"{}")

    def _destinataire(self) -> x509.Certificate:
        """Certificat du destinataire, demandé une fois puis vérifié avec la racine de la CA."""
        if self._cert is None or self._cert.not_valid_after_utc.timestamp() < time.time():
            statut, r = self._poster("/identite", None)
            if statut != 200:
                raise CanalRefuse("identité du destinataire indisponible")
            cert = x509.load_der_x509_certificate(base64.b64decode(r["cert"]))
            verifier_certificat(cert, self.identite.racine, self.attendu)
            self._cert = cert
        return self._cert

    def _envoyer_enveloppe(self, chemin: str, corps: dict):
        message, cle = enveloppe.sceller(self.identite, self._destinataire(), {"chemin": chemin, "corps": corps})
        statut, r = self._poster("/enveloppe", message)
        if statut != 200:
            raise CanalRefuse(r.get("erreur", "enveloppe refusée"))
        try:
            reponse, _, entete = enveloppe.ouvrir(self.identite, r, self.attendu, cle=cle, sens="reponse")
        except enveloppe.EnveloppeRefusee as e:
            raise CanalRefuse(f"réponse refusée : {e}") from None
        if entete["id"] != message["entete"]["id"]:
            raise CanalRefuse("réponse à un autre message")
        self.trames = [message, r]
        return reponse["statut"], reponse["corps"]

    def _ouvrir(self):
        cle = ec.generate_private_key(ec.SECP256R1())
        bonjour = json.dumps({"v": VERSION, "serveur": self.attendu, "ephemere": _spki(cle),
                              "alea": secrets.token_hex(16), "date": int(time.time()), "cert": b64(self.identite.der)})
        statut, r = self._poster("/canal", {"bonjour": bonjour,
                                            "signature": _signer(self.identite, "client", _empreinte(bonjour))})
        if statut != 200:
            raise CanalRefuse(r.get("erreur", "ouverture refusée"))
        reponse = json.loads(r["reponse"])
        cert = x509.load_der_x509_certificate(base64.b64decode(reponse["cert"]))
        verifier_certificat(cert, self.identite.racine, self.attendu)
        empreinte = _empreinte(bonjour, r["reponse"])
        _verifier_signature(cert, "serveur", empreinte, r["signature"])
        montant, descendant = _cles(cle.exchange(ec.ECDH(), _cle_ephemere(reponse["ephemere"])), empreinte)
        self._canal = [reponse["canal"], montant, descendant, 0]

    def post(self, chemin: str, corps: dict):
        if self.mode == "tls":
            return self._poster(chemin, corps)
        if self.mode == "enveloppe":
            with self._verrou:
                return self._envoyer_enveloppe(chemin, corps)
        with self._verrou:
            for essai in (1, 2):
                if self._canal is None:
                    self._ouvrir()
                self._canal[3] += 1
                canal, montant, descendant, n = self._canal
                clair = json.dumps({"methode": "POST", "chemin": chemin, "corps": corps}).encode()
                trame = {"n": n, "d": b64(montant.encrypt(_iv(n), clair, _aad(canal, n, "montant")))}
                statut, r = self._poster(f"/canal/{canal}", trame)
                if statut == 200:
                    self.trames = [trame, r]
                    r = json.loads(descendant.decrypt(_iv(n), base64.b64decode(r["d"]), _aad(canal, n, "descendant")))
                    return r["statut"], r["corps"]
                self._canal = None  # canal expiré ou serveur relancé : on en rouvre un, une seule fois
            raise CanalRefuse(r.get("erreur", "échange refusé"))
