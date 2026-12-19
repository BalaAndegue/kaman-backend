# Kaman, backend : mes données restent les miennes

Prototype de l'équipe Kaman pour le hackathon « Privacy et Sécurité » (défi 1).
Un usager confie ses données à un service public ; elles sont chiffrées dans son navigateur,
chaque agent ne voit que ce que sa tâche exige, et l'usager lit lui-même le journal des accès.

Ce dépôt contient le backend (Python, FastAPI, SQLite) : règles, coffre de clés, journal et API.
L'interface est dans [kaman-frontend](https://github.com/BalaAndegue/kaman-frontend).

Toutes les données, personnes et organisations de la démonstration sont fictives.

## Lancer

Python 3.11 ou plus récent. Cloner les deux dépôts côte à côte :

```bash
git clone https://github.com/BalaAndegue/kaman-backend.git
git clone https://github.com/BalaAndegue/kaman-frontend.git
cd kaman-backend
python3 -m venv .venv && . .venv/bin/activate     # Windows : .venv\Scripts\activate
pip install -r requirements.txt
python3 -m kaman --demo --reinitialiser
```

Ouvrir https://localhost:8443. Le certificat est auto-signé : le navigateur affiche un avertissement à
accepter une fois. Une fois installé, le prototype fonctionne sans connexion Internet.

Le backend sert l'interface trouvée dans `../frontend` ou `../kaman-frontend` (sinon : `--interface CHEMIN/public`).
Une seule origine : cookie `SameSite=Strict`, aucune ouverture CORS.

`--reinitialiser` efface les données de démonstration ; sans lui, elles sont conservées.
`--duree-exception 30` raccourcit les accès exceptionnels pour montrer leur expiration en direct.

| Compte | Rôle |
|---|---|
| amina | usagère |
| paul | agent de mairie, reçoit les dossiers |
| claire | agente de mairie, sans dossier affecté |
| sophie | superviseure de la mairie |
| daniel, esther | agent et superviseure de l'université |

Mot de passe commun : `demo-kaman-2026`. Ces comptes n'existent qu'avec `--demo`.

## Déroulé de la démonstration (6 minutes)

Préparer quatre fenêtres séparées (profils ou navigateurs différents, car la session est partagée
entre onglets) : amina, claire, paul, sophie. Lancer avec `--duree-exception 30`.

| Temps | Qui | Action | À faire remarquer |
|---|---|---|---|
| 0:00 | amina | Nouvelle demande, ajouter le champ « religion », déposer | Refus du serveur : donnée inutile au service |
| 0:50 | amina | Refaire la demande sans ce champ | Notice d'information ; chiffrement avant l'envoi |
| 1:40 | claire | « Traiter la demande » sur le dossier | Refus : dossier non affecté |
| 2:10 | paul | « Traiter la demande » | Pseudonyme et motif ; nom et contact masqués |
| 2:40 | paul, sophie | Demander l'accès au contact, puis valider | Deux personnes, justification, compte à rebours |
| 3:40 | amina | « Qui a vu mes données ? » | La tentative de Claire et la justification de Paul y sont |
| 4:20 | amina | Attaques : voler la base, chercher le nom saisi | 0 occurrence dans le vrai fichier |
| 5:00 | amina | Attaques : falsifier le journal | La rupture du sceau est localisée |
| 5:30 | amina | Nouvelle demande, choisir l'université | Même moteur, autre fichier de règles |

## Fonctionnement

```
Navigateur de l'usager             Serveur                          Navigateur de l'agent
chiffre chaque champ     ──►  moteur de règles ──► journal scellé
(AES-256-GCM)                 donnees.db : valeurs chiffrées   ──►  déchiffre les seuls
enveloppe la clé du champ     coffre : clés, comptes, journal       champs autorisés
pour le coffre (RSA-OAEP)     ré-enveloppe la clé pour l'agent
```

- **Règles** : un fichier JSON par service dans `kaman/regles/`. Ce qui n'est pas prévu est refusé.
- **Coffre** : hors du dossier du projet (`~/.kaman-coffre`, ou `KAMAN_COFFRE`).
- **Journal** : écrit avant la remise des clés, dans la même transaction. Chaque ligne est scellée
  (HMAC-SHA-256) avec la précédente. Il ne contient pas les valeurs des dossiers, mais la
  justification saisie par l'agent y figure.
- **Pseudonymes** : différents d'un service à l'autre, donc non rapprochables.
- **Effacement** : les valeurs et leurs clés sont supprimées et leurs octets réécrits.

## Lien avec la loi n° 2024/017 du 23 décembre 2024

| Article | Exigence | Dans le prototype |
|---|---|---|
| 9 | Consentement, ou dérogation prévue | Base juridique par service ; retrait qui coupe l'accès |
| 11 | Finalités déterminées | Champs et finalités fermés par la règle |
| 12, 42 | Données exactes, rectification | Correction par l'usager, mot de passe redemandé |
| 13 | Conservation limitée | Accès bloqué à l'échéance, purge |
| 21 | Information lors de la collecte | Notice affichée avant le formulaire |
| 22 (2) | Chiffrement et accès restreints | Chiffrement par champ, rôle et affectation |
| 27 (1) | Constater qui a lu quoi, et quand | Journal scellé, consultable par l'usager |
| 36 | Interconnexion encadrée | Pseudonymes distincts par service |
| 37, 38 | Effacement | Destruction des valeurs et des clés |

Les bases juridiques et durées choisies sont des hypothèses de démonstration, à valider par un juriste.

## Limites connues

- Qui contrôle le serveur **et** le coffre peut ouvrir les données : ici, les deux tournent dans le même
  processus. En production, le coffre irait sur une machine séparée ou un module matériel (HSM).
- Le serveur distribue le code JavaScript : compromis, il pourrait en servir une version piégée.
- Une base volée révèle encore des métadonnées : pseudonymes, statuts, dates, noms des champs.
- Un agent autorisé peut recopier ce qu'il voit ; l'expiration efface l'écran, pas sa mémoire.
- Le remplacement du coffre entier par une ancienne copie n'est pas détecté ; il faudrait publier
  régulièrement le dernier sceau à l'extérieur.
- Le serveur ne voit pas les valeurs : il contrôle les champs envoyés, pas leur contenu.
- Pas d'authentification à deux facteurs, de sauvegarde, ni de notification de violation (art. 22 (1)).
- Sous Windows, les droits du dossier du coffre dépendent du compte utilisateur.

## Tests

```bash
python3 -m pytest -q
```

Ils couvrent les scénarios T01 à T07 de la conception, les accès croisés entre services et la
falsification du journal.
