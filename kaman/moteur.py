"""Moteur de règles : toute opération passe par ici, et ce qui n'est pas prévu est refusé.

Le moteur ne connaît aucun métier. Ajouter un service = ajouter un fichier JSON dans regles/.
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


def charger_regles(dossier: Path) -> dict:
    """Charge et valide les règles. Une règle incohérente empêche le démarrage."""
    regles = {}
    for chemin in sorted(dossier.glob("*.json")):
        r = json.loads(chemin.read_text(encoding="utf-8"))
        manquantes = CLES_REGLE - r.keys()
        if manquantes:
            raise ValueError(f"{chemin.name} : clés manquantes {sorted(manquantes)}")
        if r["conservation_jours"] <= 0 or not r["statuts"]:
            raise ValueError(f"{chemin.name} : conservation ou statuts invalides")
        for nom, f in r["finalites"].items():
            inconnus = set(f["champs"]) - r["champs"].keys()
            if inconnus:
                raise ValueError(f"{chemin.name} : finalité {nom}, champs inconnus {sorted(inconnus)}")
            # Qui ouvre un accès exceptionnel : un superviseur (deux personnes) ou la personne concernée.
            v = f.get("exceptionnel", False)
            if v not in (False, True, "superviseur", "usager"):
                raise ValueError(f"{chemin.name} : finalité {nom}, valideur inconnu {v!r}")
            f["validation"] = "superviseur" if v is True else (v or None)
            f["exceptionnel"] = f["validation"] is not None
        st = r["sous_traitance"]
        if st["seuil"] < 5 or any("choix" not in r["champs"].get(c, {}) for c in st["champs"]):
            raise ValueError(f"{chemin.name} : sous-traitance, seuil trop bas ou champ sans liste fermée")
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
    manquants = regle["champs"].keys() - set(champs)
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
