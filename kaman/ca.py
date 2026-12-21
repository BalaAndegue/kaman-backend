"""Autorité de certification (CA) du projet.

Elle signe l'identité des serveurs. Les clients ne font confiance qu'à sa racine, remise à part
(fichier ca-racine.pem), jamais téléchargée depuis le serveur qu'elle sert à vérifier.
La clé de la CA vit dans son propre dossier ; en production, sur une machine hors ligne.
"""
import datetime
import ipaddress
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from .coffre import _ecrire_prive

JOUR = datetime.timedelta(days=1)


def _maintenant():
    return datetime.datetime.now(datetime.timezone.utc)


def pem_prive(cle) -> bytes:
    return _pem(cle)


def _pem(cle):
    return cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _nom(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def nom_commun(cert) -> str:
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


class CertificatRefuse(Exception):
    pass


def verifier_certificat(cert, racine, nom_attendu=None, instant=None):
    """Signature de la CA, période de validité, nom, et interdiction d'utiliser un certificat de CA."""
    instant = instant or _maintenant()
    if cert.issuer != racine.subject:
        raise CertificatRefuse("émetteur inconnu")
    try:
        racine.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
                                   cert.signature_hash_algorithm)
    except Exception:
        raise CertificatRefuse("signature de la CA invalide") from None
    if not cert.not_valid_before_utc <= instant <= cert.not_valid_after_utc:
        raise CertificatRefuse("certificat expiré ou pas encore valide")
    try:
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise CertificatRefuse("un certificat de CA n'identifie pas un serveur")
    except x509.ExtensionNotFound:
        raise CertificatRefuse("contraintes absentes") from None
    if nom_attendu and nom_commun(cert) != nom_attendu:
        raise CertificatRefuse(f"certificat délivré à « {nom_commun(cert)} », pas à « {nom_attendu} »")


@dataclass
class Identite:
    """Clé privée d'un serveur, son certificat, et la racine qui permet de vérifier les autres."""
    nom: str
    cle: rsa.RSAPrivateKey
    cert: x509.Certificate
    racine: x509.Certificate
    chemin_cle: Path | None = None
    chemin_cert: Path | None = None
    chemin_racine: Path | None = None

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)

    @classmethod
    def depuis_textes(cls, cle_pem: bytes, cert_pem: bytes, racine_pem: bytes) -> "Identite":
        """Hébergement : clé, certificat et racine fournis par des variables secrètes."""
        cert = x509.load_pem_x509_certificate(cert_pem)
        racine = x509.load_pem_x509_certificate(racine_pem)
        verifier_certificat(cert, racine)
        return cls(nom_commun(cert), serialization.load_pem_private_key(cle_pem, None), cert, racine)


class Autorite:
    def __init__(self, dossier: Path):
        dossier.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.chemin_racine = dossier / "ca-racine.pem"
        chemin_cle = dossier / "ca-cle.pem"
        if not chemin_cle.exists():
            cle, nom, t = rsa.generate_private_key(public_exponent=65537, key_size=3072), _nom("Kaman CA"), _maintenant()
            cert = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(cle.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(t - JOUR)
                    .not_valid_after(t + 365 * JOUR)
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle.public_key()), False)
                    .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                    .sign(cle, hashes.SHA256()))
            _ecrire_prive(chemin_cle, _pem(cle))
            self.chemin_racine.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self._cle = serialization.load_pem_private_key(chemin_cle.read_bytes(), None)
        self.racine = x509.load_pem_x509_certificate(self.chemin_racine.read_bytes())

    def emettre(self, nom: str, cle_publique, hotes=("localhost", "127.0.0.1"), jours=30):
        noms = []
        for h in hotes:
            try:
                noms.append(x509.IPAddress(ipaddress.ip_address(h)))
            except ValueError:
                noms.append(x509.DNSName(h))
        t = _maintenant()
        return (x509.CertificateBuilder().subject_name(_nom(nom)).issuer_name(self.racine.subject)
                .public_key(cle_publique).serial_number(x509.random_serial_number())
                .not_valid_before(t - JOUR).not_valid_after(t + jours * JOUR)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.SubjectAlternativeName(noms), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._cle.public_key()), False)
                .sign(self._cle, hashes.SHA256()))

    def identite(self, dossier: Path, nom: str, hotes=("localhost", "127.0.0.1")) -> Identite:
        """Clé du serveur (créée chez lui) et certificat délivré par la CA, renouvelé à chaque lancement."""
        dossier.mkdir(parents=True, exist_ok=True, mode=0o700)
        chemin_cle, chemin_cert = dossier / f"{nom}-cle.pem", dossier / f"{nom}-cert.pem"
        if not chemin_cle.exists():
            _ecrire_prive(chemin_cle, _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
        cle = serialization.load_pem_private_key(chemin_cle.read_bytes(), None)
        cert = self.emettre(nom, cle.public_key(), hotes)
        chemin_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return Identite(nom, cle, cert, self.racine, chemin_cle, chemin_cert, self.chemin_racine)
