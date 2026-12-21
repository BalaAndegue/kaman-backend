"""Enveloppe Kaman : un message signé par son émetteur et chiffré pour son seul destinataire.

Sert d'un serveur à l'autre quand le TLS mutuel est impossible, par exemple chez un hébergeur qui
termine TLS à sa frontière (Vercel) : l'hébergeur transporte le message sans pouvoir le lire ni le modifier.

1. Une clé AES-256 tirée au hasard est scellée pour le certificat du destinataire (RSA-OAEP).
2. Le corps est chiffré en AES-256-GCM ; l'en-tête (émetteur, destinataire, date, numéro) est authentifié.
3. L'émetteur signe le tout (RSA-PSS) et joint son certificat, délivré par la CA Kaman.
4. Le destinataire refuse un certificat inconnu, une signature fausse, un message ancien ou rejoué.
La réponse est chiffrée avec la même clé et signée par le destinataire.
"""
import base64
import json
import os
import secrets
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .ca import CertificatRefuse, nom_commun, verifier_certificat
from .coffre import OAEP, b64

VERSION = "kaman-enveloppe-v1"
FENETRE = 120  # secondes de tolérance sur la date d'un message
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


class EnveloppeRefusee(Exception):
    pass


def _canonique(objet) -> bytes:
    return json.dumps(objet, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def _a_signer(message: dict) -> bytes:
    return VERSION.encode() + b"\x00" + _canonique({k: v for k, v in message.items() if k != "signature"})


def sceller(identite, cert_destinataire: x509.Certificate, corps: dict, sens: str = "requete",
            cle: bytes | None = None, reference: str | None = None) -> tuple[dict, bytes]:
    """Renvoie le message à transmettre et la clé de session (gardée pour lire la réponse)."""
    cle = cle or AESGCM.generate_key(256)
    entete = {"v": VERSION, "sens": sens, "de": identite.nom, "pour": nom_commun(cert_destinataire),
              "date": int(time.time()), "id": reference or secrets.token_hex(16)}
    iv = os.urandom(12)
    message = {"entete": entete, "iv": b64(iv), "cert": b64(identite.der),
               "chiffre": b64(AESGCM(cle).encrypt(iv, _canonique(corps), _canonique(entete)))}
    if sens == "requete":
        message["cle"] = b64(cert_destinataire.public_key().encrypt(cle, OAEP))
    message["signature"] = b64(identite.cle.sign(_a_signer(message), PSS, hashes.SHA256()))
    return message, cle


def ouvrir(identite, message: dict, emetteur_attendu: str, deja_vu=None, cle: bytes | None = None,
           sens: str = "requete") -> tuple[dict, bytes, dict]:
    """Vérifie puis déchiffre. deja_vu(id) doit renvoyer vrai si ce numéro a déjà été reçu."""
    try:
        entete = message["entete"]
        cert = x509.load_der_x509_certificate(base64.b64decode(message["cert"], validate=True))
        verifier_certificat(cert, identite.racine, emetteur_attendu)
        cert.public_key().verify(base64.b64decode(message["signature"], validate=True), _a_signer(message),
                                 PSS, hashes.SHA256())
    except CertificatRefuse as e:
        raise EnveloppeRefusee(f"certificat refusé : {e}") from None
    except (InvalidSignature, KeyError, ValueError, TypeError):
        raise EnveloppeRefusee("signature ou format invalide") from None
    if entete.get("v") != VERSION or entete.get("sens") != sens or entete.get("pour") != identite.nom:
        raise EnveloppeRefusee("message destiné à un autre serveur")
    if abs(time.time() - int(entete.get("date", 0))) > FENETRE:
        raise EnveloppeRefusee("message trop ancien")
    if deja_vu and deja_vu(str(entete.get("id"))):
        raise EnveloppeRefusee("message rejoué")
    try:
        if cle is None:
            cle = identite.cle.decrypt(base64.b64decode(message["cle"], validate=True), OAEP)
        clair = AESGCM(cle).decrypt(base64.b64decode(message["iv"]), base64.b64decode(message["chiffre"]),
                                    _canonique(entete))
    except (InvalidTag, KeyError, ValueError):
        raise EnveloppeRefusee("déchiffrement impossible") from None
    return json.loads(clair), cle, entete


def cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()
