"""Coffre : clés, pseudonymes, sceau du journal.

Les valeurs sont chiffrées dans le navigateur (AES-256-GCM, une clé par champ). Le serveur ne
reçoit que le chiffré et la clé du champ, elle-même enveloppée pour le coffre (RSA-OAEP).
À la lecture, le coffre ré-enveloppe la clé pour le navigateur demandeur : aucune valeur
en clair ne passe par le serveur. Seule exception, les rubriques à liste fermée (motif, commune, filière)
que la règle déclare pour les statistiques anonymisées : voir ouvrir_categorie.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
GENESE = "0" * 64


def b64(octets: bytes) -> str:
    return base64.b64encode(octets).decode()


def _ecrire_prive(chemin: Path, contenu: bytes):
    fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(contenu)


class Coffre:
    def __init__(self, dossier: Path):
        dossier.mkdir(parents=True, exist_ok=True, mode=0o700)
        pem, secret = dossier / "coffre.pem", dossier / "secret.bin"
        if not pem.exists():
            cle = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            _ecrire_prive(pem, cle.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        if not secret.exists():
            _ecrire_prive(secret, secrets.token_bytes(32))
        self._cle = serialization.load_pem_private_key(pem.read_bytes(), password=None)
        self._secret = secret.read_bytes()
        self.publique = b64(self._cle.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

    def _hmac(self, usage: str, message: str) -> str:
        return hmac.new(self._secret, f"{usage}\x00{message}".encode(), hashlib.sha256).hexdigest()

    def pseudonyme(self, service: str, usager_id: int) -> str:
        """Différent dans chaque service : deux fichiers ne peuvent pas être rapprochés."""
        return "USG-" + self._hmac("pseudonyme", f"{service}|{usager_id}")[:10].upper()

    def verifier_enveloppe(self, enveloppe: str):
        """Refuse à la collecte une clé que le coffre ne saurait pas ouvrir."""
        if len(self._cle.decrypt(base64.b64decode(enveloppe, validate=True), OAEP)) != 32:
            raise ValueError("clé de taille inattendue")

    def reenvelopper(self, enveloppe: str, cle_publique: str) -> str:
        destinataire = serialization.load_der_public_key(base64.b64decode(cle_publique, validate=True))
        if not isinstance(destinataire, rsa.RSAPublicKey) or destinataire.key_size < 2048:
            raise ValueError("clé publique refusée")
        return b64(destinataire.encrypt(self._cle.decrypt(base64.b64decode(enveloppe), OAEP), OAEP))

    def ouvrir_categorie(self, dossier_id: str, champ: str, ligne, choix: list):
        """Seule lecture faite par le serveur : une rubrique à liste fermée, pour les statistiques.

        Une valeur hors liste est écartée : elle pourrait identifier quelqu'un."""
        cle = self._cle.decrypt(base64.b64decode(ligne["enveloppe"]), OAEP)
        try:
            valeur = AESGCM(cle).decrypt(base64.b64decode(ligne["iv"]), base64.b64decode(ligne["chiffre"]),
                                         f"{dossier_id}|{champ}".encode()).decode()
        except InvalidTag:
            return None
        return valeur if valeur in choix else None

    # --- Journal chaîné : chaque ligne est scellée avec le sceau de la précédente ---

    def sceau(self, precedent: str, entree: dict) -> str:
        texte = json.dumps(entree, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return self._hmac("journal", precedent + texte)

    def sceau_tete(self, nombre: int, dernier: str) -> str:
        return self._hmac("tete", f"{nombre}|{dernier}")

    def verifier_journal(self, lignes: list, tete) -> dict:
        precedent = GENESE
        for rang, ligne in enumerate(lignes, 1):
            entree = {k: v for k, v in ligne.items() if k != "sceau"}
            if ligne["id"] != rang or not hmac.compare_digest(self.sceau(precedent, entree), ligne["sceau"]):
                return {"integre": False, "entrees": len(lignes), "rupture": rang}
            precedent = ligne["sceau"]
        attendu = self.sceau_tete(len(lignes), precedent)
        if lignes and (tete is None or not hmac.compare_digest(attendu, tete)):
            return {"integre": False, "entrees": len(lignes), "rupture": len(lignes) + 1}
        return {"integre": True, "entrees": len(lignes), "rupture": None}


# --- Mots de passe ---

def hacher(mot_de_passe: str) -> str:
    sel = secrets.token_bytes(16)
    return f"{sel.hex()}${hashlib.scrypt(mot_de_passe.encode(), salt=sel, n=2**14, r=8, p=1).hex()}"


def verifier(mot_de_passe: str, empreinte: str) -> bool:
    sel, attendu = empreinte.split("$")
    obtenu = hashlib.scrypt(mot_de_passe.encode(), salt=bytes.fromhex(sel), n=2**14, r=8, p=1).hex()
    return hmac.compare_digest(obtenu, attendu)
