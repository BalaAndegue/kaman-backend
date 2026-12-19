"""Lancement : python3 -m kaman --demo"""
import argparse
import datetime
import ipaddress
import os
import time
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .app import creer_app
from .coffre import _ecrire_prive
from .demo import MOT_DE_PASSE, garnir


def certificat(dossier: Path):
    """Certificat TLS auto-signé, limité à cette machine et valable 30 jours."""
    cert, cle = dossier / "tls-cert.pem", dossier / "tls-cle.pem"
    jour, t = datetime.timedelta(days=1), datetime.datetime.now(datetime.timezone.utc)
    if cert.exists() and cle.exists():
        if x509.load_pem_x509_certificate(cert.read_bytes()).not_valid_after_utc > t + jour:
            return cert, cle
    cert.unlink(missing_ok=True)
    cle.unlink(missing_ok=True)
    privee = ec.generate_private_key(ec.SECP256R1())
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    c = (x509.CertificateBuilder().subject_name(nom).issuer_name(nom).public_key(privee.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(t - jour).not_valid_after(t + 30 * jour)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
         .sign(privee, hashes.SHA256()))
    _ecrire_prive(cle, privee.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    return cert, cle


def trouver_interface():
    """Cherche le dossier public/ du frontend, cloné à côté de ce dépôt."""
    parent = Path(__file__).resolve().parents[2]
    return next((d for n in ("frontend", "kaman-frontend") if (d := parent / n / "public").is_dir()), None)


def main():
    p = argparse.ArgumentParser(prog="kaman")
    p.add_argument("--demo", action="store_true", help="comptes fictifs et page d'attaques simulées")
    p.add_argument("--reinitialiser", action="store_true", help="efface les données de démonstration avant de lancer")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--duree-exception", type=int, default=300, help="durée d'un accès exceptionnel, en secondes")
    p.add_argument("--donnees", type=Path, default=Path("donnees"))
    p.add_argument("--coffre", type=Path, default=Path(os.environ.get("KAMAN_COFFRE", Path.home() / ".kaman-coffre")))
    p.add_argument("--interface", type=Path, default=trouver_interface(), help="dossier public/ du frontend")
    a = p.parse_args()
    if a.interface and not (a.interface / "index.html").is_file():
        p.error(f"pas d'index.html dans {a.interface}")
    if a.reinitialiser:
        if not a.demo:
            p.error("--reinitialiser n'est permis qu'avec --demo")
        for f in (a.donnees / "donnees.db", a.coffre / "coffre.db"):
            f.unlink(missing_ok=True)
    app = creer_app(a.donnees, a.coffre, a.demo, a.duree_exception, a.interface)
    if a.demo:
        garnir(app, int(time.time()))
        print(f"Comptes : amina, paul, claire, sophie, daniel, esther / mot de passe : {MOT_DE_PASSE}")
    cert, cle = certificat(a.coffre)
    if not a.interface:
        print("Interface introuvable : seule l'API est servie. Clonez kaman-frontend à côté de ce dossier.")
    print(f"Ouvrir https://localhost:{a.port}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=a.port, ssl_certfile=cert, ssl_keyfile=cle, log_level="warning")


if __name__ == "__main__":
    main()
