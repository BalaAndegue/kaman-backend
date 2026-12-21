"""Base PostgreSQL de test : créée au besoin, vidée avant chaque application.

Adresse : variable KAMAN_TEST_BASE, sinon le conteneur local (voir README).
"""
import os
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from kaman.app import Config, creer_app
from kaman.coffre import Coffre

URL = os.environ.get("KAMAN_TEST_BASE", "postgresql://kaman:kaman-local@127.0.0.1:5433/kaman_test")
COFFRE = Coffre(rsa.generate_private_key(public_exponent=65537, key_size=3072), os.urandom(32))
_ouvertes = []


def _creer_base():
    parties = urlsplit(URL)
    nom = parties.path.lstrip("/")
    with psycopg.connect(urlunsplit(parties._replace(path="/postgres")), autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (nom,)).fetchone():
            c.execute(f'CREATE DATABASE "{nom}"')


_creer_base()


def nouvelle_app(**options):
    """Application neuve sur une base vide."""
    app = creer_app(Config(base=URL, coffre=COFFRE, **options))
    app.state.base.vider()
    _ouvertes.append(app)
    return app


@pytest.fixture(autouse=True)
def fermer_les_bases():
    yield
    while _ouvertes:
        _ouvertes.pop().state.base.fermer()
