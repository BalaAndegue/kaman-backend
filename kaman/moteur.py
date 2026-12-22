"""Moteur de règles : toute opération passe par ici, et ce qui n'est pas prévu est refusé.

Le moteur ne connaît aucun métier : chaque structure publie son formulaire (champs, finalités, durées).
"""
import json
from dataclasses import dataclass
from pathlib import Path

CLES_REGLE = {"service", "version", "libelle", "responsable", "base_juridique",
              "conservation_jours", "champs", "finalites", "statuts", "sous_traitance", "partage_max_jours"}


@dataclass(frozen=True)
class Decision:
    autorise: bool
    motif: str
    champs: tuple = ()


TYPES_CHAMP = {"texte", "texte_long", "nombre", "date", "email", "telephone", "choix", "oui_non"}
BASES = {"consentement", "mission_interet_public", "obligation_legale", "contrat", "interet_vital"}


SENSIBILITES = ("normale", "elevee")


class RegleInvalide(ValueError):
    pass


def valider_regle(r: dict, nom: str = "règle") -> dict:
    """Vérifie et normalise une règle (fichier de départ ou formulaire publié par une structure).

    Minimisation imposée : chaque champ doit servir au moins une finalité déclarée."""
    def erreur(m):
        raise RegleInvalide(f"{nom} : {m}")
    manquantes = CLES_REGLE - r.keys()
    if manquantes:
        erreur(f"clés manquantes {sorted(manquantes)}")
    if not 1 <= int(r["conservation_jours"]) <= 3650 or not r["statuts"]:
        erreur("conservation (1 à 3650 jours) ou statuts invalides")
    if r["base_juridique"].get("type") not in BASES:
        erreur("base juridique inconnue")
    if not r["champs"] or len(r["champs"]) > 30:
        erreur("entre 1 et 30 champs")
    for cle, c in r["champs"].items():
        if not cle.replace("_", "").isalnum() or not cle.islower() or len(cle) > 40:
            erreur(f"identifiant de champ invalide « {cle} »")
        c.setdefault("type", "choix" if "choix" in c else "texte")
        c.setdefault("requis", True)
        if c["type"] not in TYPES_CHAMP or not str(c.get("libelle", "")).strip():
            erreur(f"champ {cle} : type ou libellé invalide")
        if c["type"] == "oui_non":
            c["choix"] = ["Oui", "Non"]
        if c["type"] == "choix" and len(c.get("choix") or []) < 2:
            erreur(f"champ {cle} : une liste fermée demande au moins deux choix")
        if c["type"] not in ("choix", "oui_non"):
            c.pop("choix", None)
        # Membrane du champ : niveau de sensibilité, déclaré par la structure (identifiant ou donnée sensible : « elevee »).
        c.setdefault("sensibilite", "normale")
        if c["sensibilite"] not in SENSIBILITES:
            erreur(f"champ {cle} : sensibilité inconnue « {c['sensibilite']} »")
    utilises = set()
    for f_nom, f in r["finalites"].items():
        inconnus = set(f["champs"]) - r["champs"].keys()
        if inconnus:
            erreur(f"finalité {f_nom}, champs inconnus {sorted(inconnus)}")
        if not f["champs"] or not str(f.get("libelle", "")).strip():
            erreur(f"finalité {f_nom} : libellé et champs requis")
        utilises |= set(f["champs"])
        # Qui ouvre un accès exceptionnel : un superviseur (deux personnes) ou la personne concernée.
        v = f.get("validation", f.get("exceptionnel", False)) if "validation" in f else f.get("exceptionnel", False)
        if v not in (False, True, None, "superviseur", "usager"):
            erreur(f"finalité {f_nom}, valideur inconnu {v!r}")
        f["validation"] = "superviseur" if v is True else (v or None)
        f["exceptionnel"] = f["validation"] is not None
    if not any(not f["exceptionnel"] for f in r["finalites"].values()):
        erreur("au moins une finalité ordinaire (le traitement de la demande) est nécessaire")
    if "traiter_demande" not in r["finalites"]:
        erreur("la finalité « traiter_demande » est obligatoire")
    inutiles = r["champs"].keys() - utilises
    if inutiles:
        erreur(f"minimisation : champ(s) sans finalité, à retirer : {', '.join(sorted(inutiles))}")
    st = r["sous_traitance"]
    if int(st["seuil"]) < 5 or any("choix" not in r["champs"].get(c, {}) for c in st["champs"]):
        erreur("sous-traitance : seuil trop bas ou champ sans liste fermée")
    if any(r["champs"][c]["sensibilite"] == "elevee" for c in st["champs"]):
        erreur("sous-traitance : un champ de sensibilité élevée ne sort jamais vers le sous-traitant")
    return r


def charger_regles(dossier: Path) -> dict:
    """Règles de départ (fichiers JSON) : elles amorcent la base, où chaque structure publie ensuite les siennes."""
    regles = {}
    for chemin in sorted(dossier.glob("*.json")):
        r = valider_regle(json.loads(chemin.read_text(encoding="utf-8")), chemin.name)
        regles[r["service"]] = r
    if not regles:
        raise ValueError("Aucune règle trouvée")
    return regles


def refus(motif: str) -> Decision:
    return Decision(False, motif)


def decider_collecte(regle, acteur, champs, consentement) -> Decision:
    if acteur["role"] != "usager":
        return refus("Seul un usager peut déposer une demande")
    en_trop = set(champs) - regle["champs"].keys()
    if en_trop:
        return refus("Champ non nécessaire à ce service : " + ", ".join(sorted(en_trop)))
    manquants = {k for k, c in regle["champs"].items() if c.get("requis", True)} - set(champs)
    if manquants:
        return refus("Champ manquant : " + ", ".join(sorted(manquants)))
    if regle["base_juridique"]["type"] == "consentement" and not consentement:
        return refus("Consentement requis et non donné")
    return Decision(True, "Collecte limitée aux champs prévus", tuple(sorted(champs)))


def _contexte_agent(regle, acteur, dossier, maintenant):
    """Contrôles communs à tout agent. Renvoie un refus, ou None si tout est en ordre."""
    if acteur["role"] != "agent":
        return refus("Rôle non habilité")
    if acteur["service"] != dossier["service"]:
        return refus("Dossier d'un autre service")
    if dossier["agent_id"] != acteur["id"]:
        return refus("Dossier non affecté à cet agent")
    if maintenant >= dossier["expire_le"]:
        return refus("Durée de conservation dépassée")
    if regle["base_juridique"]["type"] == "consentement" and not dossier["consentement"]:
        return refus("Consentement retiré par l'usager")
    if dossier.get("accord_parental") in ("en attente", "refusé"):
        return refus("Personne mineure : accord parental requis (loi n° 2024/017, art. 9 (3))")
    return None


def decider_lecture(regle, acteur, dossier, finalite, maintenant, autorisation=None) -> Decision:
    f = regle["finalites"].get(finalite)
    if f is None:
        return refus("Finalité non prévue par la règle")
    bloque = _contexte_agent(regle, acteur, dossier, maintenant)
    if bloque:
        return bloque
    if f["exceptionnel"]:
        if autorisation is None:
            return refus("Accès exceptionnel sans accord en cours" if f["validation"] == "usager"
                         else "Accès exceptionnel sans validation en cours")
        return Decision(True, "Accès accordé par la personne concernée" if f["validation"] == "usager"
                        else "Accès exceptionnel validé par une autre personne", tuple(f["champs"]))
    return Decision(True, "Agent affecté, finalité conforme", tuple(f["champs"]))


def decider_partage(regle, dossier, champs, jours, maintenant) -> Decision:
    """L'usager ouvre lui-même certains champs à un autre usager, pour une durée limitée."""
    if not champs or set(champs) - regle["champs"].keys():
        return refus("Choisissez des champs de ce dossier")
    if not 1 <= jours <= regle["partage_max_jours"]:
        return refus(f"Durée de partage : 1 à {regle['partage_max_jours']} jours")
    if maintenant >= dossier["expire_le"]:
        return refus("Durée de conservation dépassée")
    return Decision(True, f"Partage ouvert pour {jours} jour(s)", tuple(sorted(set(champs))))


def decider_beneficiaire(dossier, partage, maintenant, champ=None) -> Decision:
    """Accès d'un usager au dossier d'un autre. champ est renseigné pour une correction."""
    if partage is None:
        return refus("Dossier non partagé avec cet usager")
    if maintenant >= min(partage["expire_le"], dossier["expire_le"]):
        return refus("Partage expiré")
    champs = tuple(partage["champs"].split(","))
    if champ is not None:
        if not partage["modifier"] or champ not in champs:
            return refus("Partage sans droit de correction sur ce champ")
        return Decision(True, "Correction par une personne autorisée par l'usager", (champ,))
    return Decision(True, "Partage accordé par l'usager", champs)


def decider_demande_exception(regle, acteur, dossier, finalite, maintenant) -> Decision:
    f = regle["finalites"].get(finalite)
    if f is None or not f["exceptionnel"]:
        return refus("Cette finalité n'ouvre pas d'accès exceptionnel")
    qui = "à la personne concernée" if f["validation"] == "usager" else "au superviseur"
    return _contexte_agent(regle, acteur, dossier, maintenant) or Decision(
        True, f"Demande transmise {qui}", tuple(f["champs"]))


def decider_statut(regle, acteur, dossier, statut, maintenant) -> Decision:
    if statut not in regle["statuts"]:
        return refus("Statut non prévu par la règle")
    return _contexte_agent(regle, acteur, dossier, maintenant) or Decision(True, f"Statut : {statut}")


def decider_consentement(est_proprietaire: bool, demande) -> Decision:
    """Accès soumis à la personne concernée : elle seule accepte ou refuse, pour une durée qu'elle choisit."""
    if demande["valideur"] != "usager":
        return refus("Cette demande est validée par un superviseur")
    if not est_proprietaire:
        return refus("Seule la personne concernée peut répondre")
    return Decision(True, "Réponse de la personne concernée")


def decider_validation(acteur, demande) -> Decision:
    if demande["valideur"] != "superviseur":
        return refus("Cette demande attend la réponse de la personne concernée")
    if acteur["role"] != "superviseur" or acteur["service"] != demande["service"]:
        return refus("Seul un superviseur du service peut décider")
    if acteur["id"] == demande["agent_id"]:
        return refus("On ne valide pas sa propre demande")
    return Decision(True, "Superviseur habilité")
