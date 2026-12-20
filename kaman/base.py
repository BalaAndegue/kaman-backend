"""Deux fichiers séparés : donnees.db (métier, chiffré) et coffre.db (clés, comptes, journal)."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .coffre import GENESE, Coffre

SCHEMA = """
CREATE TABLE IF NOT EXISTS main.dossiers(
  id TEXT PRIMARY KEY, service TEXT NOT NULL, pseudonyme TEXT NOT NULL, statut TEXT NOT NULL,
  agent_id INTEGER NOT NULL, cree_le INTEGER NOT NULL, expire_le INTEGER NOT NULL,
  regle_version TEXT NOT NULL, consentement INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS main.valeurs(
  dossier_id TEXT NOT NULL, champ TEXT NOT NULL, iv TEXT NOT NULL, chiffre TEXT NOT NULL,
  PRIMARY KEY(dossier_id, champ));
CREATE TABLE IF NOT EXISTS coffre.cles(
  dossier_id TEXT NOT NULL, champ TEXT NOT NULL, enveloppe TEXT NOT NULL, PRIMARY KEY(dossier_id, champ));
CREATE TABLE IF NOT EXISTS coffre.comptes(
  id INTEGER PRIMARY KEY, identifiant TEXT UNIQUE NOT NULL, empreinte TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('usager','agent','superviseur')), service TEXT, nom TEXT);
CREATE TABLE IF NOT EXISTS coffre.sessions(
  jeton TEXT PRIMARY KEY, compte_id INTEGER NOT NULL, expire_le INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS coffre.exceptions(
  id INTEGER PRIMARY KEY, dossier_id TEXT NOT NULL, service TEXT NOT NULL, agent_id INTEGER NOT NULL,
  finalite TEXT NOT NULL, justification TEXT NOT NULL, etat TEXT NOT NULL DEFAULT 'en attente',
  demande_le INTEGER NOT NULL, expire_le INTEGER);
CREATE TABLE IF NOT EXISTS coffre.partages(
  id INTEGER PRIMARY KEY, dossier_id TEXT NOT NULL, proprietaire_id INTEGER NOT NULL,
  beneficiaire_id INTEGER NOT NULL, champs TEXT NOT NULL, modifier INTEGER NOT NULL, expire_le INTEGER NOT NULL,
  UNIQUE(dossier_id, beneficiaire_id));
CREATE TABLE IF NOT EXISTS coffre.signalements(
  id INTEGER PRIMARY KEY, journal_id INTEGER UNIQUE NOT NULL, dossier_id TEXT NOT NULL, service TEXT NOT NULL,
  motif TEXT NOT NULL, reponse TEXT, cree_le INTEGER NOT NULL, repondu_le INTEGER);
CREATE TABLE IF NOT EXISTS coffre.journal(
  id INTEGER PRIMARY KEY, date INTEGER NOT NULL, acteur TEXT NOT NULL, role TEXT NOT NULL,
  action TEXT NOT NULL, dossier_id TEXT, service TEXT, pseudonyme TEXT, champs TEXT NOT NULL,
  finalite TEXT NOT NULL, decision TEXT NOT NULL, motif TEXT NOT NULL, regle_version TEXT NOT NULL,
  sceau TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS coffre.tete(id INTEGER PRIMARY KEY CHECK(id = 1), sceau TEXT NOT NULL);
"""


class Refus(Exception):
    """Opération refusée : la trace au journal est conservée (la transaction est validée)."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class Base:
    def __init__(self, donnees: Path, coffre: Path, cles: Coffre):
        donnees.mkdir(parents=True, exist_ok=True)
        self.chemin, self.chemin_coffre, self.cles = donnees / "donnees.db", coffre / "coffre.db", cles
        self.chemin_coffre.touch(mode=0o600)
        self.chemin_coffre.chmod(0o600)
        with self.ouvrir() as c:
            for ordre in SCHEMA.split(";"):
                c.execute(ordre)

    @contextmanager
    def ouvrir(self):
        """Une transaction par requête. BEGIN IMMEDIATE sérialise les écritures du journal."""
        c = sqlite3.connect(self.chemin, timeout=10, isolation_level=None, check_same_thread=False)
        c.row_factory = sqlite3.Row
        try:
            c.execute("ATTACH DATABASE ? AS coffre", (str(self.chemin_coffre),))
            # Les octets effacés sont réécrits : une clé supprimée ne traîne pas dans le fichier.
            c.execute("PRAGMA main.secure_delete=ON").fetchall()
            c.execute("PRAGMA coffre.secure_delete=ON").fetchall()
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except Refus:
                c.execute("COMMIT")
                raise
            except BaseException:
                if c.in_transaction:
                    c.execute("ROLLBACK")
                raise
        finally:
            c.close()

    def journaliser(self, c, date, acteur, action, decision, dossier=None, finalite="", version=""):
        """Écrit avant toute remise de clé, dans la même transaction. Jamais de valeur personnelle."""
        dernier = c.execute("SELECT id, sceau FROM coffre.journal ORDER BY id DESC LIMIT 1").fetchone()
        rang, precedent = (dernier["id"] + 1, dernier["sceau"]) if dernier else (1, GENESE)
        entree = {
            "id": rang, "date": date, "acteur": acteur["nom"] or acteur["identifiant"],
            "role": acteur["role"], "action": action,
            "dossier_id": dossier["id"] if dossier else None,
            "service": dossier["service"] if dossier else acteur["service"],
            "pseudonyme": dossier["pseudonyme"] if dossier else None,
            "champs": ", ".join(decision.champs), "finalite": finalite,
            "decision": "autorisé" if decision.autorise else "refusé",
            "motif": decision.motif, "regle_version": version}
        sceau = self.cles.sceau(precedent, entree)
        colonnes = [*entree, "sceau"]
        c.execute(f"INSERT INTO coffre.journal({','.join(colonnes)}) VALUES({','.join('?' * len(colonnes))})",
                  [*entree.values(), sceau])
        c.execute("INSERT OR REPLACE INTO coffre.tete VALUES(1, ?)", (self.cles.sceau_tete(rang, sceau),))

    def lire_journal(self, c):
        lignes = [dict(l) for l in c.execute("SELECT * FROM coffre.journal ORDER BY id")]
        tete = c.execute("SELECT sceau FROM coffre.tete").fetchone()
        return lignes, tete["sceau"] if tete else None
